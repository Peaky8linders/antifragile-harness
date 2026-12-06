"""Fix planning and application, in three tiers.

Given a project directory the loop scans it, plans a fix for every gap it has
one for, and (with ``apply=True``) carries the plan out. There are two kinds of
fix, and they are kept strictly apart:

**Starter files** (free). A new file the team still has to complete: an
audit-log helper, an approval gate, a model card template. Every starter file
begins with an ``antifragile-harness:scaffold`` marker, and the scanner ignores
a marked file (and any document that still has ``<FILL IN: ...>`` lines), so
writing one never moves a score. The gap closes when a person wires the code
in, or fills the document in, and deletes the marker line. The loop used to
count its own stubs as evidence: an unused constants file took Art. 50
transparency from 0% to 100% while users still saw no disclosure. It no longer
can.

**Real fixes** (Pro). A deterministic edit to the project's own configuration
or code that makes a specific gap go away: least-privilege Claude Code
settings, ``.env`` kept out of git, timeouts on outbound HTTP calls. Each one
is written with the original bytes kept, re-scanned, and kept only if its gap
is no longer reported and no score dropped; otherwise the file is restored.

What each plan may do (see :mod:`scanner.licensing`):

* **free** — the full plan, and up to three starter files written per run.
* **pro** — real fixes applied and verified, and every planned starter file.
* **team** — also a receipt per change in ``.antifragile-harness/fix-receipts.jsonl``,
  which the sealed dossier includes (:mod:`scanner.receipts`).

Default mode is a **safe dry-run** (``apply=False``): the plan is returned and
nothing is written. Nothing is ever written outside the scanned root, an
existing file is never replaced by a starter file, and a project that is not an
AI system gets no proposals at all. Pure-offline; no network calls.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import io
import json
import re
import tokenize
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

import structlog
from pydantic import BaseModel, Field

from scanner import grounding
from scanner.kb import get_dimension
from scanner.licensing import FREE_SCAFFOLDS_PER_RUN, License, current_license, upgrade_hint
from scanner.log_config import configure_console_logging
from scanner.models import ScanResult
from scanner.orchestrator import scan_project
from scanner.paths import scaffold_marker_line
from scanner.receipts import FixReceipt, append_receipts
from scanner.refs import split_dimension_articles

logger = structlog.get_logger(__name__)

__all__ = [
    "FixProposal",
    "FixLoopResult",
    "ManualFix",
    "DETERMINISTIC_FIXERS",
    "REAL_FIXERS",
    "plan_fixes",
    "proposal_status",
    "rank_gaps",
    "run_fix_loop",
    "main",
]

# A score at or above this band is treated as "broad evidence" and not worth
# remediating — mirrors the orchestrator's 80-pt incident-grounding cutoff. A
# dimension scoring below it is actionable.
_ACTIONABLE_BELOW = 85.0
# Per-dimension score may not drop by more than this without tripping the
# regression guard. Tiny epsilon absorbs float rounding only.
_REGRESSION_EPSILON = 0.05


# ── Models ──────────────────────────────────────────────────────────────────


class FixProposal(BaseModel):
    """One concrete fix for one gap or weak area.

    ``content`` is the complete new text of ``target_path`` (relative to the
    scanned project root). ``action`` says which kind of fix it is:

    * ``"scaffold"`` — a new starter file, marked so it is no evidence until a
      person completes it. Free.
    * ``"fix"`` — a real edit that must make the gaps in ``closes`` disappear
      from a re-scan (for the file ``closes_path``, when set). Pro.

    ``creates_file`` is False when the fix edits a file that already exists;
    ``change_summary`` then says in one sentence what changes.
    """

    id: str
    dimension: str
    article: str
    title: str
    rationale: str
    fix_kind: Literal["deterministic", "assisted"]
    target_path: str
    content: str
    creates_file: bool = True
    verification: str
    grounded_obligation: str = ""
    action: Literal["scaffold", "fix"] = "scaffold"
    tier: Literal["free", "pro", "team"] = "free"
    closes: list[str] = Field(default_factory=list)
    closes_path: str = ""
    change_summary: str = ""


class ManualFix(BaseModel):
    """A gap that no automatic fix or starter file closes: what to do by hand."""

    title: str
    where: str = ""
    priority: Literal["ship_now", "enterprise_deals", "later_2027"] = "enterprise_deals"
    fix: str = ""
    effort: str = ""


class FixLoopResult(BaseModel):
    """Outcome of a :func:`run_fix_loop` call.

    ``proposals`` is the plan. In a dry run nothing else is filled in except
    ``locked`` / ``not_written``, which say what an apply under the current
    license would leave out. After an apply, every proposal id is in exactly
    one of: ``applied`` (a real fix, verified by re-scan), ``scaffolded`` (a
    starter file, not evidence yet), ``skipped_regressions`` (rolled back: a
    score dropped), ``unverified`` (rolled back: its gap was still reported),
    ``refused`` (not written, with the reason), ``locked`` or ``not_written``.
    Scores only move for ``applied`` fixes.
    """

    project_name: str
    iterations: int
    baseline_overall: float
    final_overall: float
    overall_delta: float
    dimension_deltas: dict[str, float] = Field(default_factory=dict)
    proposals: list[FixProposal] = Field(default_factory=list)
    # Every gap still open that no real fix in ``proposals`` closes, with the
    # advice the founder brief gives for it. Together with ``proposals`` this
    # is the whole plan: no gap is left without a next step.
    by_hand: list[ManualFix] = Field(default_factory=list)
    applied: list[str] = Field(default_factory=list)
    scaffolded: list[str] = Field(default_factory=list)
    skipped_regressions: list[str] = Field(default_factory=list)
    unverified: list[str] = Field(default_factory=list)
    refused: dict[str, str] = Field(default_factory=dict)
    # Real fixes the current license cannot apply, and starter files beyond the
    # free plan's per-run limit.
    locked: list[str] = Field(default_factory=list)
    not_written: list[str] = Field(default_factory=list)
    # Starter-file targets that were not proposed because the file exists.
    already_present: list[str] = Field(default_factory=list)
    # Starter files in the project that are still waiting to be completed.
    pending_scaffolds: list[str] = Field(default_factory=list)
    tier: str = "free"
    license: str = "Free plan"
    upgrade_hint: str = ""
    receipts: list[FixReceipt] = Field(default_factory=list)
    receipts_path: str = ""
    converged: bool = False
    llm_used: bool = False
    # False when the scanned project is not an AI system (EU AI Act Art. 3(1)):
    # the loop short-circuits, proposes nothing, and writes nothing. ``scope_note``
    # carries the human-readable reason (mirrors ``ScanResult.scope_note``).
    is_ai_system: bool = True
    scope_note: str = ""


# ── Article weighting + gap ranking ──────────────────────────────────────────

# Article importance weights driving gap ranking. Higher = remediate first.
# Anchored on the command-md priority order (risk_mgmt > data_gov >
# human_oversight > logging > rest) projected onto the underlying articles.
_ARTICLE_WEIGHTS: dict[int, float] = {
    9: 5.0,    # risk management — foundational, blocks conformity assessment
    10: 4.5,   # data governance — provenance affects everything downstream
    14: 4.0,   # human oversight — hard legal requirement for high-risk
    12: 3.5,   # record-keeping — auditability
    11: 3.0,   # technical documentation
    15: 3.0,   # accuracy / robustness / security
    13: 2.5,   # transparency
    17: 2.5,   # quality management system
}
_DEFAULT_ARTICLE_WEIGHT = 1.0

# Tie-break priority among dimensions with equal rank score (command md §2).
# Lower index = higher priority.
_TIE_BREAK_ORDER: list[str] = [
    "risk_mgmt",
    "data_gov",
    "human_oversight",
    "logging",
]

# Startup / founder-first priority weights (profile="startup"):
# Live enforcement & immediate security blockers rank highest, ahead of
# Annex III high-risk obligations deferred to 2 December 2027 under
# Regulation (EU) 2026/1744 (Digital Omnibus on AI).
_STARTUP_DIM_WEIGHTS: dict[str, float] = {
    "content_transparency": 6.0,   # Art. 50 — live since 2 Aug 2026
    "transparency": 5.9,           # Art. 50 user disclosure — live since 2 Aug 2026
    "tool_governance": 5.8,        # Live agentic / MCP privilege blocker
    "security": 5.5,               # Live cybersecurity / prompt-injection blocker
    "access_control": 5.0,         # Live IAM / secret / agent permissions blocker
    "supply_chain": 4.8,           # Live unpinned MCP / dependency blocker
    "logging": 4.5,                # Live operational auditability
    "ai_literacy": 4.2,            # Art. 4 — live since 2 Feb 2025
    "human_oversight": 3.5,
    "risk_mgmt": 3.0,              # Annex III — deferred to 2 Dec 2027
    "data_gov": 2.8,               # Annex III — deferred to 2 Dec 2027
    "tech_docs": 2.6,              # Annex III — deferred to 2 Dec 2027
    "fundamental_rights": 2.5,     # Annex III / Art. 27 — deferred to 2 Dec 2027
    "deployer_obligations": 2.5,   # Annex III / Art. 26-27 — deferred to 2 Dec 2027
    "quality_management": 2.5,     # Annex III / Art. 17 — deferred to 2 Dec 2027
    "conformity_assessment": 2.5,  # Annex III / Art. 43 — deferred to 2 Dec 2027
    "decision_governance": 3.0,
}

_STARTUP_TIE_BREAK_ORDER: list[str] = [
    "content_transparency",
    "tool_governance",
    "security",
    "access_control",
    "logging",
    "risk_mgmt",
]

_VALID_PROFILES = frozenset({"regulatory", "startup"})


def _dimension_weight(
    dim_id: str,
    profile: Literal["regulatory", "startup"] = "regulatory",
) -> float:
    """Return the importance weight for a KB dimension under ``profile``.

    Under ``"regulatory"`` (default), resolves the dimension's compound
    ``article`` field to AI Act article numbers and takes the max per-article
    weight. Under ``"startup"``, prioritises live Art. 50 transparency and
    operational security/tool-governance blockers ahead of Annex III dimensions
    deferred to 2 Dec 2027.
    """
    if profile == "startup":
        if dim_id in _STARTUP_DIM_WEIGHTS:
            return _STARTUP_DIM_WEIGHTS[dim_id]
        reg = _dimension_weight(dim_id, "regulatory")
        return min(3.0, reg)
    dim = get_dimension(dim_id)
    if dim is None:
        return _DEFAULT_ARTICLE_WEIGHT
    weights = [
        _ARTICLE_WEIGHTS.get(_article_number(ref), _DEFAULT_ARTICLE_WEIGHT)
        for ref in split_dimension_articles(dim.article)
    ]
    return max(weights) if weights else _DEFAULT_ARTICLE_WEIGHT


def _article_number(canonical_ref: str) -> int:
    """Pull the integer article number out of a canonical ``"Art. N"`` ref."""
    digits = "".join(ch for ch in canonical_ref if ch.isdigit())
    return int(digits) if digits else -1


def _tie_break_key(
    dim_id: str,
    profile: Literal["regulatory", "startup"] = "regulatory",
) -> int:
    """Tie-break sort key: profile priority dims first, then alphabetical."""
    order = _STARTUP_TIE_BREAK_ORDER if profile == "startup" else _TIE_BREAK_ORDER
    if dim_id in order:
        return order.index(dim_id)
    return len(order)


def rank_gaps(
    result: ScanResult,
    *,
    profile: Literal["regulatory", "startup"] = "regulatory",
) -> list[tuple[str, float]]:
    """Rank actionable (gap / low-score) dimensions, worst-first.

    A dimension is actionable when its compliance score is below the
    "broad evidence" band (:data:`_ACTIONABLE_BELOW`). Ranking score is
    ``(_ACTIONABLE_BELOW - score) x dimension_weight(profile)``.

    * ``profile="regulatory"`` (default): weights by EU AI Act article
      importance (Art. 9 risk_mgmt > Art. 10 data_gov > Art. 14 human_oversight
      > Art. 12 logging > rest).
    * ``profile="startup"``: weights live obligations & security blockers
      highest (Art. 50 ``content_transparency``, ``tool_governance``,
      ``security``, ``access_control``, ``logging``) ahead of Annex III
      dimensions deferred to 2 December 2027.

    Returns ``[(dimension_id, raw_score), ...]`` worst-first. A project that is
    not an AI system (EU AI Act Art. 3(1)) has nothing actionable — the
    Regulation does not govern it — so ranking is empty regardless of any
    incidental findings.
    """
    if profile not in _VALID_PROFILES:
        raise ValueError(
            f"Unknown fix-loop profile {profile!r}; expected one of {sorted(_VALID_PROFILES)}"
        )
    if not result.is_ai_system:
        return []

    actionable = [
        (dim_id, score)
        for dim_id, score in result.compliance_scores.items()
        if score < _ACTIONABLE_BELOW
    ]

    def sort_key(item: tuple[str, float]) -> tuple[float, int, float, str]:
        dim_id, score = item
        rank_score = (_ACTIONABLE_BELOW - score) * _dimension_weight(dim_id, profile)
        # Negate rank_score so higher rank sorts first under ascending sort.
        return (-rank_score, _tie_break_key(dim_id, profile), score, dim_id)

    actionable.sort(key=sort_key)
    return actionable


# ── Starter files (free tier) ────────────────────────────────────────────────
#
# Each scaffolder returns a FixProposal for a NEW file that starts with the
# `antifragile-harness:scaffold` marker. The scanner ignores a marked file (and
# any document that still has `<FILL IN: ...>` lines), so writing one never
# moves a score: the gap stays open until a person wires the code in, or fills
# the document in, and deletes the marker line. Facts are never invented.

_EVIDENCE_DIR = "compliance_evidence"
_CODE_HINT = "starter code, not wired in yet. Use it from your app, then delete this line."
_DOC_HINT = "replace every FILL IN line with your own facts, then delete this line."


def _py_scaffold(body: str, hint: str = _CODE_HINT) -> str:
    return scaffold_marker_line("#", hint) + body


def _md_scaffold(body: str) -> str:
    return scaffold_marker_line("<!--", _DOC_HINT) + body


def _obligation_for(article_field: str) -> str:
    """Return the obligation text for the first resolvable article of a field."""
    for ref in split_dimension_articles(article_field):
        text = grounding.obligation_text(ref)
        if text:
            return text
    return ""


def _fix_logging(root: Path) -> FixProposal:
    """Audit-log helper for AI calls (stdlib only)."""
    content = _py_scaffold(
        '"""Audit logging for AI calls (EU AI Act Art. 12, record-keeping).\n\n'
        "Call ``log_ai_call`` around every model call so each one leaves a\n"
        "structured, correlatable record.\n"
        '"""\n\n'
        "from __future__ import annotations\n\n"
        "import json\n"
        "import logging\n"
        "import time\n"
        "import uuid\n\n"
        'logger = logging.getLogger("ai_audit")\n\n\n'
        "def log_ai_call(\n"
        "    *,\n"
        "    model: str,\n"
        "    user_id: str | None,\n"
        "    prompt_chars: int,\n"
        "    response_chars: int,\n"
        "    request_id: str | None = None,\n"
        ") -> str:\n"
        '    """Record one AI call as a JSON log line and return its request id."""\n'
        "    request_id = request_id or uuid.uuid4().hex\n"
        "    logger.info(json.dumps({\n"
        '        "event": "ai_call",\n'
        '        "request_id": request_id,\n'
        '        "model": model,\n'
        '        "user_id": user_id,\n'
        '        "prompt_chars": prompt_chars,\n'
        '        "response_chars": response_chars,\n'
        '        "ts": time.time(),\n'
        "    }))\n"
        "    return request_id\n"
    )
    return FixProposal(
        id="fix-logging",
        dimension="logging",
        article="Art. 12",
        title="Add an audit-log helper for AI calls",
        rationale=(
            "No structured logging detected. Art. 12 requires automatic recording of "
            "events over the system lifetime; one JSON line per AI call with a request "
            "id is the usual starting point."
        ),
        fix_kind="deterministic",
        target_path=f"{_EVIDENCE_DIR}/logging_setup.py",
        content=content,
        verification=(
            "Call log_ai_call() around your model calls and delete the scaffold line; "
            "the logging check then sees logging.getLogger in use."
        ),
        grounded_obligation=grounding.obligation_text("Art. 12"),
    )


def _fix_human_oversight(root: Path) -> FixProposal:
    """Approval-gate helper for consequential AI decisions."""
    content = _py_scaffold(
        '"""Human oversight hooks (EU AI Act Art. 14).\n\n'
        "Route low-confidence or consequential AI decisions to a person who can\n"
        "approve, override or stop them.\n"
        '"""\n\n'
        "from __future__ import annotations\n\n"
        "import logging\n\n"
        'logger = logging.getLogger("ai_oversight")\n\n'
        "REVIEW_THRESHOLD = 0.7\n\n\n"
        "def approval_gate(decision: object, *, confidence: float) -> dict:\n"
        '    """Send a low-confidence decision to human review instead of acting on it.\n\n'
        "    Returns a status the caller must respect: ``pending_approval`` means\n"
        "    escalate to a human reviewer and wait; a reviewer may always override.\n"
        '    """\n'
        "    if confidence < REVIEW_THRESHOLD:\n"
        '        logger.info("escalate_to_human_review confidence=%s", confidence)\n'
        '        return {"status": "pending_approval", "decision": decision, "override_allowed": True}\n'
        '    return {"status": "auto_approved", "decision": decision, "override_allowed": True}\n'
    )
    return FixProposal(
        id="fix-human-oversight",
        dimension="human_oversight",
        article="Art. 14",
        title="Add a human approval gate with override and escalation",
        rationale=(
            "No human oversight mechanism detected. Art. 14 requires high-risk systems "
            "be effectively overseen by natural persons, who can intervene or stop them."
        ),
        fix_kind="deterministic",
        target_path=f"{_EVIDENCE_DIR}/human_oversight.py",
        content=content,
        verification=(
            "Call approval_gate() before consequential actions and delete the scaffold "
            "line; the human-oversight check then sees the gate in use."
        ),
        grounded_obligation=grounding.obligation_text("Art. 14"),
    )


def _fix_tech_docs(root: Path) -> FixProposal:
    """Model card template. Every fact is a <FILL IN: ...> placeholder."""
    content = _md_scaffold(
        "# Model Card\n\n"
        "> EU AI Act Art. 11 / Annex IV technical documentation.\n\n"
        "## Intended use\n<FILL IN: the intended purpose and deployment context>\n\n"
        "## Limitations\n<FILL IN: known limitations and out-of-scope uses>\n\n"
        "## Metrics\n<FILL IN: performance metrics and how they were measured>\n\n"
        "## Training data\n<FILL IN: training/validation/test data sources>\n\n"
        "## Evaluation\n<FILL IN: evaluation protocol and results>\n\n"
        "## Ethical considerations\n<FILL IN: ethical considerations>\n\n"
        "## Bias\n<FILL IN: bias assessment across protected groups>\n"
    )
    return FixProposal(
        id="fix-tech-docs",
        dimension="tech_docs",
        article="Art. 11",
        title="Add a MODEL_CARD.md template (Annex IV)",
        rationale=(
            "Technical documentation is thin. Art. 11 requires Annex IV documentation "
            "before market placement; a model card is the usual evidence."
        ),
        fix_kind="deterministic",
        target_path="MODEL_CARD.md",
        content=content,
        verification="Fill in every placeholder and delete the scaffold line; the documentation check then reads the card.",
        grounded_obligation=grounding.obligation_text("Art. 11"),
    )


def _fix_test_suite(root: Path) -> FixProposal:
    """Behaviour-test skeleton. Each test is skipped until it checks something real."""
    content = _py_scaffold(
        '"""Model-behaviour tests (EU AI Act Art. 9 risk management).\n\n'
        "Each test below is skipped until you replace its body with a real check\n"
        "against your own AI feature.\n"
        '"""\n\n'
        "from __future__ import annotations\n\n"
        "import pytest\n\n\n"
        '@pytest.mark.skip(reason="Scaffold: send a known injection string to your AI endpoint")\n'
        "def test_prompt_injection_is_refused() -> None:\n"
        '    """An instruction hidden in user input must not override the system prompt."""\n'
        "    raise NotImplementedError\n\n\n"
        '@pytest.mark.skip(reason="Scaffold: call your AI feature with a fixed input")\n'
        "def test_output_matches_expected_schema() -> None:\n"
        '    """The response must have the fields and types the rest of the app relies on."""\n'
        "    raise NotImplementedError\n\n\n"
        '@pytest.mark.skip(reason="Scaffold: use a case your product must never get wrong")\n'
        "def test_known_bad_case_is_handled() -> None:\n"
        '    """A documented failure case must be refused or sent to human review."""\n'
        "    raise NotImplementedError\n",
        "starter tests, all skipped. Replace each body with a real check, then delete this line.",
    )
    return FixProposal(
        id="fix-test-suite",
        dimension="test_suite",
        article="Art. 9",
        title="Add a model-behaviour test skeleton",
        rationale=(
            "Insufficient test coverage for model behaviour. Art. 9 requires a "
            "continuous risk-management process with executable verification."
        ),
        fix_kind="deterministic",
        target_path="tests/test_compliance_behaviour.py",
        content=content,
        verification="Replace the skipped tests with real checks and delete the scaffold line; the test check then counts them.",
        grounded_obligation=grounding.obligation_text("Art. 9"),
    )


def _fix_data_gov(root: Path) -> FixProposal:
    """Data card template. Every fact is a <FILL IN: ...> placeholder."""
    content = _md_scaffold(
        "# Data Card\n\n"
        "> EU AI Act Art. 10 data governance.\n\n"
        "## Sources\n<FILL IN: where the training/validation/test data came from>\n\n"
        "## Collection\n<FILL IN: collection methodology and consent basis>\n\n"
        "## Preparation\n<FILL IN: cleaning, labelling, and split methodology>\n\n"
        "## Bias assessment\n<FILL IN: examination for biases that could affect "
        "health, safety, or fundamental rights>\n\n"
        "## Representativeness\n<FILL IN: how the data is relevant and "
        "sufficiently representative for the intended purpose>\n"
    )
    return FixProposal(
        id="fix-data-gov",
        dimension="data_gov",
        article="Art. 10",
        title="Add a DATA_CARD.md template",
        rationale=(
            "Data governance documentation missing. Art. 10 requires documented data "
            "governance covering sources, preparation, and bias examination."
        ),
        fix_kind="deterministic",
        target_path="DATA_CARD.md",
        content=content,
        verification="Fill in every placeholder and delete the scaffold line; the documentation check then reads the card.",
        grounded_obligation=grounding.obligation_text("Art. 10"),
    )


def _fix_documentation(root: Path) -> FixProposal:
    """Architecture document template."""
    content = _md_scaffold(
        "# Architecture\n\n"
        "> EU AI Act Art. 11 system documentation.\n\n"
        "## Overview\n<FILL IN: high-level system architecture>\n\n"
        "## Data flow\n<FILL IN: how data flows from input to AI output>\n\n"
        "## Components\n<FILL IN: model, serving, and oversight components>\n"
    )
    return FixProposal(
        id="fix-documentation",
        dimension="documentation",
        article="Art. 11",
        title="Add an ARCHITECTURE.md template",
        rationale=(
            "No architecture documentation found. Art. 11 / Annex IV expects a "
            "description of the system's design and data flow."
        ),
        fix_kind="deterministic",
        target_path="ARCHITECTURE.md",
        content=content,
        verification="Fill in every placeholder and delete the scaffold line; the documentation check then reads it.",
        grounded_obligation=grounding.obligation_text("Art. 11"),
    )


def _fix_fairness_testing(root: Path) -> FixProposal:
    """Fairness metric helper (needs the fairlearn package)."""
    content = _py_scaffold(
        '"""Fairness / bias testing (EU AI Act Art. 10 data governance, Art. 9 risk).\n\n'
        "Computes a demographic-parity (disparate-impact) metric. Needs the\n"
        "``fairlearn`` package: add it to your dependencies first.\n"
        '"""\n\n'
        "from __future__ import annotations\n\n"
        "from fairlearn.metrics import demographic_parity_difference\n\n\n"
        "def disparate_impact(y_true: object, y_pred: object, sensitive: object) -> float:\n"
        '    """Return the demographic-parity difference across a protected group."""\n'
        "    return float(\n"
        "        demographic_parity_difference(\n"
        "            y_true, y_pred, sensitive_features=sensitive\n"
        "        )\n"
        "    )\n",
        "starter code, not wired in yet. Run it on your evaluation data in CI, then delete this line.",
    )
    return FixProposal(
        id="fix-fairness-testing",
        dimension="fairness_testing",
        article="Art. 10",
        title="Add a fairlearn disparate-impact helper",
        rationale=(
            "No fairness testing detected. Art. 10 requires examining data and models "
            "for biases affecting health, safety, or fundamental rights."
        ),
        fix_kind="deterministic",
        target_path=f"{_EVIDENCE_DIR}/fairness_tests.py",
        content=content,
        verification="Run disparate_impact() on your evaluation data and delete the scaffold line; the fairness check then sees it.",
        grounded_obligation=grounding.obligation_text("Art. 10"),
    )


def _fix_configuration(root: Path) -> FixProposal:
    """Dockerfile starter for a reproducible deployment."""
    content = (
        scaffold_marker_line("#", "starter Dockerfile. Adjust the install and start commands to your app, then delete this line.")
        + "# EU AI Act Art. 15: a pinned, reproducible deployment image.\n"
        "FROM python:3.14-slim\n"
        "WORKDIR /app\n"
        "COPY . .\n"
        "# Replace with your own install step (requirements.txt, pyproject.toml, ...).\n"
        "RUN pip install --no-cache-dir -r requirements.txt\n"
        "# Replace with the command that starts your app.\n"
        'CMD ["python", "main.py"]\n'
    )
    return FixProposal(
        id="fix-configuration",
        dimension="configuration",
        article="Art. 15",
        title="Add a Dockerfile starter for reproducible deployment",
        rationale=(
            "No containerisation detected. Reproducible deployment supports Art. 15 "
            "consistent-performance and the QMS infrastructure controls."
        ),
        fix_kind="deterministic",
        target_path="Dockerfile",
        content=content,
        verification="Adjust the two marked commands and delete the scaffold line; the configuration check then sees the Dockerfile.",
        grounded_obligation=grounding.obligation_text("Art. 15"),
    )


def _fix_art50_transparency(root: Path) -> FixProposal:
    """AI-interaction disclosure helper (Art. 50(1))."""
    content = _py_scaffold(
        '"""AI-interaction disclosure (EU AI Act Art. 50(1), in force since 2 August 2026).\n\n'
        "People must be told they are dealing with an AI. Show the notice where they\n"
        "meet it: in the chat window, the first reply, or the API response your\n"
        "client renders.\n\n"
        "Generated images, audio or video also need machine-readable marking\n"
        "(Art. 50(2)), for example C2PA content credentials from a real library.\n"
        "This file does not do that.\n"
        '"""\n\n'
        "from __future__ import annotations\n\n"
        'AI_DISCLOSURE_NOTICE = "You are chatting with an AI assistant."\n'
        'AI_GENERATED_LABEL = "AI-generated"\n\n\n'
        "def with_ai_disclosure(payload: dict) -> dict:\n"
        '    """Attach the disclosure to an API response so the client can show it."""\n'
        '    return {**payload, "ai_disclosure": AI_DISCLOSURE_NOTICE}\n',
        "starter code, not wired in yet. Show AI_DISCLOSURE_NOTICE where users meet your AI, then delete this line.",
    )
    return FixProposal(
        id="fix-art50-transparency",
        dimension="content_transparency",
        article="Art. 50",
        title="Add an AI-interaction disclosure helper",
        rationale=(
            "Article 50(1) requires telling people they are interacting with an AI. It has "
            "applied since 2 August 2026. The notice only counts once users can see it."
        ),
        fix_kind="deterministic",
        target_path=f"{_EVIDENCE_DIR}/transparency_disclosure.py",
        content=content,
        verification=(
            "Return or render the notice from your chat endpoint and delete the scaffold "
            "line; the Art. 50 check then finds live disclosure copy in product code."
        ),
        grounded_obligation=grounding.obligation_text("Art. 50"),
    )


def _fix_fria(root: Path) -> FixProposal:
    """Fundamental Rights Impact Assessment template."""
    content = _md_scaffold(
        "# Fundamental Rights Impact Assessment (FRIA)\n\n"
        "> EU AI Act Art. 27 deployer obligation for high-risk AI systems.\n\n"
        "## 1. Deployment Context & Intended Purpose\n"
        "<FILL IN: Describe the specific use-case and context of deployment>\n\n"
        "## 2. Categories of Natural Persons Likely Affected\n"
        "<FILL IN: Identify affected groups, including vulnerable populations>\n\n"
        "## 3. Specific Fundamental Rights Risks\n"
        "<FILL IN: Assess risks to human dignity, privacy, non-discrimination, and workers>\n\n"
        "## 4. Human Oversight Plan\n"
        "<FILL IN: Designate qualified individuals assigned to oversight per Art. 14>\n\n"
        "## 5. Mitigation Measures & Review Cycle\n"
        "<FILL IN: Document risk-mitigation measures and periodic review intervals>\n"
    )
    return FixProposal(
        id="fix-fria",
        dimension="deployer_obligations",
        article="Art. 27",
        title="Add a FRIA_ASSESSMENT.md template",
        rationale=(
            "Art. 27 requires deployers of high-risk AI systems to perform and document a "
            "Fundamental Rights Impact Assessment prior to deployment."
        ),
        fix_kind="deterministic",
        target_path="FRIA_ASSESSMENT.md",
        content=content,
        verification="Fill in every placeholder and delete the scaffold line; the documentation check then reads the assessment.",
        grounded_obligation=grounding.obligation_text("Art. 27"),
    )


def _fix_tool_governance(root: Path) -> FixProposal:
    """Tool policy starter: host allowlist, per-tool scopes, pinned MCP servers."""
    content = _py_scaffold(
        '"""Tool governance policy (EU AI Act Art. 15(4) / prEN 18282).\n\n'
        "Enforces limits outside the model:\n"
        "- a host allowlist checked before any outbound tool call,\n"
        "- an explicit scope per tool with ``@require_scope``,\n"
        "- exact versions for every MCP server the agent may load.\n"
        '"""\n\n'
        "from __future__ import annotations\n\n"
        "from collections.abc import Callable\n"
        "from functools import wraps\n"
        "from typing import Any\n"
        "from urllib.parse import urlparse\n\n"
        "# Hosts your tools may call (SSRF defence, OWASP MCP05). Replace with your own.\n"
        'ALLOWED_HOSTS: frozenset[str] = frozenset({"api.internal.example"})\n\n'
        "# One least-privilege scope list per tool (OWASP MCP02). Replace with your tools.\n"
        "TOOL_SCOPE_REGISTRY: dict[str, tuple[str, ...]] = {\n"
        '    "read_report": ("read:reports",),\n'
        "}\n\n"
        "# Exact versions of the MCP servers in use (OWASP MCP04). Replace with yours.\n"
        "PINNED_MCP_SERVERS: dict[str, str] = {\n"
        '    "your-mcp-server": "your-mcp-server@0.0.0",\n'
        "}\n\n\n"
        "def validate_url(url: str) -> bool:\n"
        '    """Return True only when ``url`` targets an allowlisted host over HTTPS."""\n'
        "    parsed = urlparse(url)\n"
        '    return parsed.scheme == "https" and (parsed.hostname in ALLOWED_HOSTS)\n\n\n'
        "def require_scope(scope: str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:\n"
        '    """Decorator: the caller must hold ``scope`` to run the tool."""\n'
        "    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:\n"
        "        @wraps(fn)\n"
        "        def wrapper(*args: Any, granted_scopes: set[str], **kwargs: Any) -> Any:\n"
        "            if scope not in granted_scopes:\n"
        '                raise PermissionError(f"Missing required tool scope: {scope}")\n'
        "            return fn(*args, **kwargs)\n"
        "        return wrapper\n"
        "    return decorator\n\n\n"
        '@require_scope("read:reports")\n'
        "def read_report(report_id: str) -> str:\n"
        '    """Example tool. Replace with your own."""\n'
        "    return report_id\n",
        "starter code, not wired in yet. Put your own hosts, tools and versions in, use it from your agent, then delete this line.",
    )
    return FixProposal(
        id="fix-tool-governance",
        dimension="tool_governance",
        article="Art. 15",
        title="Add a tool policy starter (host allowlist, scopes, pinned servers)",
        rationale=(
            "Execution-layer tool governance mitigates prompt-injected SSRF, scope overgrant, "
            "and unpinned MCP rug-pulls (Art. 15(4), prEN 18282, OWASP MCP Top 10)."
        ),
        fix_kind="deterministic",
        target_path=f"{_EVIDENCE_DIR}/mcp_tool_policy.py",
        content=content,
        verification="Use @require_scope on your agent's tools and delete the scaffold line; the privilege check then sees the registry.",
        grounded_obligation=grounding.obligation_text("Art. 15"),
    )


def _fix_claude_code_security(root: Path) -> FixProposal:
    """Claude Code security checklist. The Pro fix edits .claude/settings.json itself."""
    content = _md_scaffold(
        "# Claude Code Security Baseline\n\n"
        "> Aligned with EU AI Act Art. 15(3)-(4), Art. 9(2) and Art. 12(1).\n\n"
        "## 1. Least-privilege `.claude/settings.json`\n\n"
        "```json\n"
        "{\n"
        '  "permissions": {\n'
        '    "allow": ["Read", "Grep", "Glob"],\n'
        '    "deny": [\n'
        '      "Read(./.env)",\n'
        '      "Read(./.env.*)",\n'
        '      "Read(**/*.pem)",\n'
        '      "Read(**/*.key)",\n'
        '      "Bash(rm -rf:*)",\n'
        '      "Bash(sudo:*)"\n'
        "    ]\n"
        "  },\n"
        '  "enableAllProjectMcpServers": false,\n'
        '  "enabledPlugins": {\n'
        '    "claude-security@claude-plugins-official": true\n'
        "  }\n"
        "}\n"
        "```\n\n"
        "MCP servers this project allows:\n\n"
        "<FILL IN: the MCP server ids for enabledMcpjsonServers>\n\n"
        "## 2. `/claude-security` and PR review checklist\n\n"
        "- [ ] Run `/claude-security` locally before opening high-impact PRs.\n"
        "- [ ] Enable `anthropics/claude-code-security-review` on `pull_request` events with `comment-pr: true`.\n"
        "- [ ] Maintain `THREAT_MODEL.md` or `.claude/threat-model.md` covering trust boundaries and data flows.\n"
        "- [ ] Pin all MCP server packages with exact versions or SHA-256 integrity digests.\n"
        "- [ ] Keep Claude Code OpenTelemetry or Claude Compliance API activity logs for Art. 12/26 audit trails.\n"
    )
    return FixProposal(
        id="fix-claude-code-security",
        dimension="access_control",
        article="Art. 15",
        title="Add a Claude Code security baseline and PR review checklist",
        rationale=(
            "A least-privilege `.claude/settings.json` template, the official Claude Code "
            "Security plugin and a PR security review checklist (Art. 15(3)-(4), Art. 9(2))."
        ),
        fix_kind="deterministic",
        target_path=f"{_EVIDENCE_DIR}/claude_security_baseline.md",
        content=content,
        verification="Apply the settings to `.claude/settings.json`, tick the checklist and delete the scaffold line.",
        grounded_obligation=grounding.obligation_text("Art. 15"),
    )


DETERMINISTIC_FIXERS: dict[str, Callable[[Path], FixProposal]] = {
    "logging": _fix_logging,
    "human_oversight": _fix_human_oversight,
    "tech_docs": _fix_tech_docs,
    "test_suite": _fix_test_suite,
    "data_gov": _fix_data_gov,
    "documentation": _fix_documentation,
    "fairness_testing": _fix_fairness_testing,
    "configuration": _fix_configuration,
    "art50_transparency": _fix_art50_transparency,
    "fria": _fix_fria,
    "tool_governance": _fix_tool_governance,
    "claude_code_security": _fix_claude_code_security,
}

# Maps a ranked KB dimension id to the scaffolder for it, when the dimension id
# is not itself a scaffolder key. An area with no entry gets no starter file:
# `security` used to be answered with a Dockerfile and `access_control` with a
# Claude Code checklist, whether or not either had anything to do with the gap.
_DIMENSION_TO_FIXER: dict[str, str] = {
    "risk_mgmt": "test_suite",
    "quality_management": "test_suite",
    "transparency": "art50_transparency",
    "content_transparency": "art50_transparency",
    "deployer_obligations": "fria",
    "infra_mlops": "configuration",
    "decision_governance": "human_oversight",
}


def _fixer_key_for_dimension(dim_id: str) -> str | None:
    """Resolve a ranked dimension id to a :data:`DETERMINISTIC_FIXERS` key."""
    if dim_id in DETERMINISTIC_FIXERS:
        return dim_id
    return _DIMENSION_TO_FIXER.get(dim_id)


def _build_proposal(dim_id: str, root: Path) -> FixProposal | None:
    """Build the starter-file proposal for a dimension, or None."""
    fixer_key = _fixer_key_for_dimension(dim_id)
    if fixer_key is None:
        return None
    proposal = DETERMINISTIC_FIXERS[fixer_key](root)
    # A scaffolder named after its technique (e.g. "test_suite") serves a KB
    # dimension (risk_mgmt). Report the dimension the user sees scored.
    if proposal.dimension != dim_id and get_dimension(proposal.dimension) is None:
        proposal = proposal.model_copy(update={"dimension": dim_id})
    return proposal


# ── Real fixes (Pro) ─────────────────────────────────────────────────────────
#
# A real fix edits the project's own configuration or code so that a specific
# gap is actually gone. Each one is deterministic, is written only after the
# original bytes are kept for rollback, and is accepted only when a re-scan
# shows its gap closed and no score lower than before.

_GAP_ENV_NOT_IGNORED = ".env file not in .gitignore"
_GAP_OVERPRIVILEGED = "Overprivileged Claude Code permissions configuration"
_GAP_MCP_AUTOAPPROVE = "Unrestricted MCP server auto-approval enabled in Claude Code settings"
_GAP_HTTP_TIMEOUT = "HTTP request missing explicit timeout="

_CLAUDE_SETTINGS = ".claude/settings.json"
_PROTECTIVE_DENY_RULES: tuple[str, ...] = (
    "Read(./.env)",
    "Read(./.env.*)",
    "Read(./secrets/**)",
    "Read(**/*.pem)",
    "Read(**/*.key)",
    "Bash(rm -rf:*)",
    "Bash(sudo:*)",
    "Bash(git push --force:*)",
)
_HTTP_VERBS = frozenset({"get", "post", "put", "delete"})
_DEFAULT_HTTP_TIMEOUT = 30


def _has_gap(scan: ScanResult, title: str, path: str = "") -> bool:
    """True when the scan still reports the gap ``title`` (in ``path`` when given)."""
    if path:
        return any(ff.file_path == path and title in ff.gaps for ff in scan.file_findings)
    return any(c.compliance_impact == "gap" and c.name == title for c in scan.components)


def _read_text(path: Path) -> str | None:
    """Read a file without translating its line endings (an edit must keep them)."""
    try:
        with path.open(encoding="utf-8", newline="") as handle:
            return handle.read()
    except (OSError, UnicodeDecodeError):
        return None


def _real_fix_gitignore_env(scan: ScanResult, root: Path) -> FixProposal | None:
    """Keep `.env` out of version control."""
    if not _has_gap(scan, _GAP_ENV_NOT_IGNORED):
        return None
    target = root / ".gitignore"
    existing = _read_text(target) if target.exists() else ""
    if existing is None:
        return None
    eol = "\r\n" if "\r\n" in existing else "\n"
    block = eol.join(["# Local secrets (added by antifragile-harness)", ".env", ".env.*", "!.env.example", ""])
    content = (existing.rstrip("\r\n") + eol + eol if existing.strip() else "") + block
    return FixProposal(
        id="fix-gitignore-env",
        dimension="security",
        article="Art. 15",
        title="Keep .env files out of version control",
        rationale=(
            "A `.env` file exists but `.gitignore` does not exclude it, so secrets can be "
            "committed. If it is already committed, also run `git rm --cached .env` and "
            "rotate the secrets it holds."
        ),
        fix_kind="deterministic",
        target_path=".gitignore",
        content=content,
        creates_file=not target.exists(),
        verification="Re-scan: the '.env file not in .gitignore' gap is gone.",
        grounded_obligation=grounding.obligation_text("Art. 15"),
        action="fix",
        tier="pro",
        closes=[_GAP_ENV_NOT_IGNORED],
        change_summary="Adds `.env` and `.env.*` (keeping `.env.example`) to `.gitignore`.",
    )


def _real_fix_claude_settings(scan: ScanResult, root: Path) -> FixProposal | None:
    """Bring `.claude/settings.json` down to least privilege."""
    open_gaps = [t for t in (_GAP_OVERPRIVILEGED, _GAP_MCP_AUTOAPPROVE) if _has_gap(scan, t, _CLAUDE_SETTINGS)]
    if not open_gaps:
        return None
    raw = _read_text(root / _CLAUDE_SETTINGS)
    if raw is None:
        return None
    try:
        settings = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(settings, dict):
        return None

    from scanner.analyzers.claude_code_security import _OVERPRIVILEGED_ALLOW_RE

    changes: list[str] = []
    perms = settings.get("permissions")
    if not isinstance(perms, dict):
        perms = {}
    for holder, label in ((settings, ""), (perms, "permissions.")):
        if holder.get("bypassPermissions") is True:
            del holder["bypassPermissions"]
            changes.append(f"removes `{label}bypassPermissions`")
        if str(holder.get("defaultMode") or "").strip().lower() == "bypasspermissions":
            del holder["defaultMode"]
            changes.append(f"removes `{label}defaultMode: bypassPermissions`")

    allow = perms.get("allow")
    if isinstance(allow, list):
        dangerous = [r for r in allow if isinstance(r, str) and _OVERPRIVILEGED_ALLOW_RE.match(r.strip())]
        if dangerous:
            perms["allow"] = [r for r in allow if r not in dangerous]
            changes.append("removes the allow rule(s) " + ", ".join(f"`{r}`" for r in dangerous[:4]))

    has_allowlist = any(
        isinstance(settings.get(key), list) and settings.get(key)
        for key in ("enabledMcpjsonServers", "allowedMcpServers")
    )
    if settings.get("enableAllProjectMcpServers") is True and not has_allowlist:
        settings["enableAllProjectMcpServers"] = False
        changes.append("turns off `enableAllProjectMcpServers`")

    raw_deny = perms.get("deny")
    deny: list[object] = list(raw_deny) if isinstance(raw_deny, list) else []
    missing =[rule for rule in _PROTECTIVE_DENY_RULES if rule not in deny]
    if missing:
        perms["deny"] = [*deny, *missing]
        changes.append(f"adds {len(missing)} deny rule(s) for secrets and destructive commands")

    if not changes:
        return None
    settings["permissions"] = perms
    return FixProposal(
        id="fix-claude-settings",
        dimension="access_control",
        article="Art. 15",
        title="Tighten .claude/settings.json to least privilege",
        rationale=(
            "The Claude Code settings let the coding agent run unrestricted or destructive "
            "commands, or auto-approve any MCP server a branch adds. A prompt-injected agent "
            "could then read secrets or run commands without anyone approving them."
        ),
        fix_kind="deterministic",
        target_path=_CLAUDE_SETTINGS,
        content=json.dumps(settings, indent=2, ensure_ascii=False) + "\n",
        creates_file=False,
        verification="Re-scan: the Claude Code permission gaps are gone and the deny rules count as evidence.",
        grounded_obligation=grounding.obligation_text("Art. 15"),
        action="fix",
        tier="pro",
        closes=open_gaps,
        closes_path=_CLAUDE_SETTINGS,
        change_summary="In `.claude/settings.json`: " + "; ".join(changes) + ".",
    )


def _add_request_timeouts(source: str) -> tuple[str, int, int]:
    """Add ``timeout=`` to every ``requests.<verb>(...)`` call that has none.

    Returns ``(new_source, edited, unfixable)``. Works on Python tokens, so
    parentheses inside strings and multi-line calls are handled; a call that
    forwards ``**kwargs`` is left alone (it may already pass a timeout) and
    counted as unfixable.
    """
    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(source).readline))
    except (tokenize.TokenError, IndentationError, SyntaxError):
        return source, 0, 0
    skip = {tokenize.NL, tokenize.NEWLINE, tokenize.COMMENT, tokenize.INDENT, tokenize.DEDENT}
    insertions: list[tuple[int, int, str]] = []
    unfixable = 0
    for i in range(len(tokens) - 3):
        name, dot, verb, opener = tokens[i : i + 4]
        if not (
            name.type == tokenize.NAME and name.string == "requests" and dot.string == "."
            and verb.type == tokenize.NAME and verb.string in _HTTP_VERBS and opener.string == "("
        ):
            continue
        depth = 0
        has_timeout = has_splat = False
        last = opener
        close = None
        for j in range(i + 3, len(tokens)):
            tok = tokens[j]
            if tok.type == tokenize.OP and tok.string in {"(", "[", "{"}:
                depth += 1
            elif tok.type == tokenize.OP and tok.string in {")", "]", "}"}:
                depth -= 1
                if depth == 0:
                    close = tok
                    break
            elif depth == 1:
                if tok.type == tokenize.OP and tok.string == "**":
                    has_splat = True
                if (
                    tok.type == tokenize.NAME and tok.string == "timeout"
                    and j + 1 < len(tokens) and tokens[j + 1].string == "="
                ):
                    has_timeout = True
            if tok.type not in skip:
                last = tok
        if close is None or has_timeout:
            continue
        if has_splat:
            unfixable += 1
            continue
        if last is opener:
            insertions.append((*close.start, f"timeout={_DEFAULT_HTTP_TIMEOUT}"))
        elif last.string == ",":
            insertions.append((*last.end, f" timeout={_DEFAULT_HTTP_TIMEOUT},"))
        else:
            insertions.append((*last.end, f", timeout={_DEFAULT_HTTP_TIMEOUT}"))
    if not insertions:
        return source, 0, unfixable
    lines = source.split("\n")  # the tokenizer's notion of a line; "\r" stays put
    for row, col, text in sorted(insertions, reverse=True):
        line = lines[row - 1]
        lines[row - 1] = line[:col] + text + line[col:]
    new_source = "\n".join(lines)
    try:
        ast.parse(new_source)
    except (SyntaxError, ValueError):
        return source, 0, unfixable
    return new_source, len(insertions), unfixable


def _real_fix_http_timeouts(scan: ScanResult, root: Path) -> FixProposal | None:
    """Give outbound `requests` calls a timeout, one file per proposal."""
    for ff in scan.file_findings:
        if _GAP_HTTP_TIMEOUT not in ff.gaps or not ff.file_path.endswith(".py"):
            continue
        try:
            target = _resolve_target(root, ff.file_path)
        except ValueError:
            continue
        source = _read_text(target)
        if source is None:
            continue
        new_source, edited, unfixable = _add_request_timeouts(source)
        if not edited or unfixable:
            # A file with a `**kwargs` call needs a person to decide; leave it whole.
            continue
        return FixProposal(
            id=f"fix-http-timeouts-{_slug(ff.file_path)}",
            dimension="security",
            article="Art. 15",
            title=f"Add timeouts to HTTP calls in {ff.file_path}",
            rationale=(
                "An outbound HTTP call without a timeout can hang forever and take the "
                f"service down with it. Sets {_DEFAULT_HTTP_TIMEOUT} seconds; raise it for "
                "endpoints that are slow by design."
            ),
            fix_kind="deterministic",
            target_path=ff.file_path,
            content=new_source,
            creates_file=False,
            verification="Re-scan: the file is no longer reported for a missing timeout.",
            grounded_obligation=grounding.obligation_text("Art. 15"),
            action="fix",
            tier="pro",
            closes=[_GAP_HTTP_TIMEOUT],
            closes_path=ff.file_path,
            change_summary=f"Adds `timeout={_DEFAULT_HTTP_TIMEOUT}` to {edited} `requests` call(s) in `{ff.file_path}`.",
        )
    return None


REAL_FIXERS: dict[str, Callable[[ScanResult, Path], FixProposal | None]] = {
    "claude_settings": _real_fix_claude_settings,
    "gitignore_env": _real_fix_gitignore_env,
    "http_timeouts": _real_fix_http_timeouts,
}

_SLUG_RE = re.compile(r"[^a-z0-9]+")


def _slug(text: str) -> str:
    return _SLUG_RE.sub("-", text.lower()).strip("-")[:48] or "file"


# ── Planning ─────────────────────────────────────────────────────────────────


def _plan_real_fixes(scan: ScanResult, root: Path) -> list[FixProposal]:
    proposals: list[FixProposal] = []
    for fixer in REAL_FIXERS.values():
        try:
            proposal = fixer(scan, root)
        except Exception as exc:  # noqa: BLE001 - one fixer must never break the plan
            logger.warning("real_fixer_failed", fixer=getattr(fixer, "__name__", "?"), error=str(exc)[:200])
            continue
        if proposal is not None:
            proposals.append(proposal)
    return proposals


def _plan_scaffolds(
    scan: ScanResult, root: Path, profile: Literal["regulatory", "startup"]
) -> tuple[list[FixProposal], list[str]]:
    """Starter files for the ranked weak areas, and the targets that already exist.

    A target that is already on disk is never proposed: the loop will not
    overwrite it, so promising to write it would be a plan that cannot happen.
    """
    proposals: list[FixProposal] = []
    existing: list[str] = []
    seen: set[str] = set()
    for dim_id, _score in rank_gaps(scan, profile=profile):
        proposal = _build_proposal(dim_id, root)
        if proposal is None or proposal.target_path in seen:
            continue
        seen.add(proposal.target_path)
        try:
            exists = _resolve_target(root, proposal.target_path).exists()
        except ValueError:
            continue
        if exists:
            existing.append(proposal.target_path)
            continue
        proposals.append(proposal)
    return proposals, existing


def plan_fixes(
    scan: ScanResult,
    root: Path | str,
    *,
    profile: Literal["regulatory", "startup"] = "regulatory",
) -> list[FixProposal]:
    """Every fix available for ``scan``: real fixes first, then starter files by rank."""
    root_path = Path(root).resolve()
    scaffolds, _existing = _plan_scaffolds(scan, root_path, profile)
    return [*_plan_real_fixes(scan, root_path), *scaffolds]


# ── Apply / revert helpers ───────────────────────────────────────────────────


def _resolve_target(root: Path, target_path: str) -> Path:
    """Resolve a proposal's relative target to an absolute path under ``root``.

    Raises :class:`ValueError` if the resolved path escapes the scanned root —
    a hard safety boundary (fixers never write outside the project).
    """
    resolved = (root / target_path).resolve()
    root_resolved = root.resolve()
    if resolved == root_resolved:
        # ".", "", or any path that resolves to the root itself is not a writable
        # target (write_text on a directory raises) — reject before that crash.
        raise ValueError(f"target_path resolves to the project root: {target_path!r}")
    if root_resolved not in resolved.parents:
        raise ValueError(f"refusing to write outside scanned root: {target_path}")
    return resolved


class _Written(BaseModel):
    """What one applied proposal changed, kept so it can be undone exactly."""

    model_config = {"arbitrary_types_allowed": True}

    target: Path
    original: bytes | None = None  # None = the file did not exist before
    created_dirs: list[Path] = Field(default_factory=list)


def _apply_proposal(root: Path, proposal: FixProposal) -> list[Path]:
    """Write a NEW file for ``proposal`` under ``root``. Returns the paths it created.

    Refuses to overwrite a pre-existing file: clobbering a user's hand-written
    ``Dockerfile`` / ``MODEL_CARD.md`` would be data loss. Used for starter
    files; real fixes that edit a file go through :func:`_write`.
    """
    written = _write(root, proposal, allow_replace=False)
    return [written.target, *written.created_dirs]


def _write(root: Path, proposal: FixProposal, *, allow_replace: bool) -> _Written:
    """Write a proposal, remembering the original bytes for an exact rollback."""
    target = _resolve_target(root, proposal.target_path)
    original: bytes | None = None
    if target.exists():
        if not allow_replace or proposal.creates_file:
            raise ValueError(f"refusing to overwrite existing file: {proposal.target_path}")
        if not target.is_file() or target.is_symlink():
            raise ValueError(f"refusing to edit a non-regular file: {proposal.target_path}")
        original = target.read_bytes()
    elif not proposal.creates_file:
        raise ValueError(f"file to edit no longer exists: {proposal.target_path}")
    # Track directories we create so a revert can clean up empties too. Probe
    # before mkdir so the refusal paths above leave the tree untouched.
    missing_parents: list[Path] = []
    probe = target.parent
    while not probe.exists():
        missing_parents.append(probe)
        probe = probe.parent
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(proposal.content, encoding="utf-8", newline="")
    return _Written(target=target, original=original, created_dirs=missing_parents)


def _undo(written: _Written) -> None:
    """Put the project back exactly as it was before one proposal was written."""
    try:
        if written.original is None:
            if written.target.is_file():
                written.target.unlink()
        else:
            written.target.write_bytes(written.original)
        for directory in written.created_dirs:  # innermost first
            if directory.is_dir() and not any(directory.iterdir()):
                directory.rmdir()
    except OSError as exc:
        logger.warning("revert_failed", path=str(written.target), error=str(exc)[:120])


def _revert(created: list[Path]) -> None:
    """Remove files/dirs a rejected fix created (files first, then empty dirs)."""
    for path in created:
        try:
            if path.is_file():
                path.unlink()
            elif path.is_dir() and not any(path.iterdir()):
                path.rmdir()
        except OSError as exc:
            logger.debug("revert_failed", path=str(path), error=str(exc)[:120])


def _regressed_dimensions(
    before: dict[str, float], after: dict[str, float]
) -> list[str]:
    """Return dimensions whose score dropped beyond the epsilon vs ``before``."""
    return sorted(
        dim_id
        for dim_id, before_score in before.items()
        if after.get(dim_id, before_score) < before_score - _REGRESSION_EPSILON
    )


def _sha256(data: bytes | None) -> str:
    return hashlib.sha256(data).hexdigest() if data is not None else ""


# ── Main loop ────────────────────────────────────────────────────────────────


def run_fix_loop(
    root: Path | str,
    *,
    top_n: int | None = None,
    max_iterations: int = 5,
    apply: bool = False,
    use_llm: bool | None = None,
    min_delta: float = 0.1,
    profile: Literal["regulatory", "startup"] = "regulatory",
    license_: License | None = None,
    **_ignored: object,
) -> FixLoopResult:
    """Plan fixes for a project and, with ``apply=True``, carry them out.

    Args:
        root: Project directory to scan and (optionally) fix.
        top_n: How many starter files to write in one run. Default: three on
            the free plan (its per-run limit), all planned ones with a Pro or
            Team license.
        max_iterations: Cap on re-plan rounds for real fixes (a fix can expose
            the next one, e.g. timeouts in another file).
        apply: When False (default, SAFE) only the plan is returned — nothing
            is written. When True, real fixes are applied and verified (Pro)
            and starter files are written.
        use_llm: Deprecated, ignored. Fixes that need judgement belong in the
            host Claude Code session (``/ai-act-scan-fix``).
        min_delta: Deprecated, ignored (kept for backwards compatibility).
        profile: Ranking for starter files — ``"regulatory"`` (default) or
            ``"startup"`` (live Art. 50 and security areas first).
        license_: The license to act under. Default: the one in effect on this
            machine (:func:`scanner.licensing.current_license`).

    Returns:
        A :class:`FixLoopResult` with the plan and what happened to each proposal.
    """
    if profile not in _VALID_PROFILES:
        raise ValueError(
            f"Unknown fix-loop profile {profile!r}; expected one of {sorted(_VALID_PROFILES)}"
        )
    root_path = Path(root).resolve()
    if not root_path.is_dir():
        raise ValueError(f"Not a directory: {root_path}")
    active = license_ if license_ is not None else current_license()

    baseline = scan_project(root_path)

    # Out-of-scope short-circuit: the EU AI Act only governs AI systems
    # (Art. 3(1)). If the baseline scan found no AI/ML/agent signal, propose
    # nothing and write nothing.
    if not baseline.is_ai_system:
        logger.info("fix_loop_out_of_scope", project=baseline.project_name)
        return FixLoopResult(
            project_name=baseline.project_name,
            iterations=0,
            baseline_overall=round(baseline.overall_compliance_pct, 1),
            final_overall=round(baseline.overall_compliance_pct, 1),
            overall_delta=0.0,
            converged=True,
            is_ai_system=False,
            scope_note=baseline.scope_note,
            tier=active.tier,
            license=active.summary(),
        )

    can_fix = active.allows("apply_real_fixes")
    scaffold_limit = _scaffold_limit(top_n, active)

    proposals: list[FixProposal] = []
    seen_ids: set[str] = set()

    def remember(items: list[FixProposal]) -> list[FixProposal]:
        fresh = [p for p in items if p.id not in seen_ids]
        seen_ids.update(p.id for p in fresh)
        proposals.extend(fresh)
        return fresh

    applied: list[str] = []
    scaffolded: list[str] = []
    skipped_regressions: list[str] = []
    unverified: list[str] = []
    refused: dict[str, str] = {}
    receipts: list[FixReceipt] = []
    current = baseline
    iterations = 0

    # 1. Real fixes: apply, re-scan, keep only what closes its gap.
    real = remember(_plan_real_fixes(current, root_path))
    if apply and can_fix:
        while real and iterations < max_iterations:
            iterations += 1
            kept_this_round = 0
            for proposal in real:
                outcome, rescanned, receipt = _apply_real_fix(root_path, proposal, current)
                if outcome == "applied" and rescanned is not None:
                    applied.append(proposal.id)
                    kept_this_round += 1
                    if receipt is not None:
                        receipts.append(receipt)
                    current = rescanned
                elif outcome == "regressed":
                    skipped_regressions.append(proposal.id)
                elif outcome == "unverified":
                    unverified.append(proposal.id)
                else:
                    refused[proposal.id] = outcome
            if not kept_this_round:
                break
            real = remember(_plan_real_fixes(current, root_path))
    locked = [] if can_fix else [p.id for p in proposals if p.action == "fix"]

    # 2. Starter files: new files only, never evidence until completed.
    scaffolds, existing = _plan_scaffolds(current, root_path, profile)
    scaffolds = remember(scaffolds)
    to_write, not_written = scaffolds[:scaffold_limit], [p.id for p in scaffolds[scaffold_limit:]]
    if apply:
        iterations = max(iterations, 1)
        for proposal in to_write:
            try:
                written = _write(root_path, proposal, allow_replace=False)
            except (ValueError, OSError) as exc:
                logger.warning("scaffold_refused", target=proposal.target_path, error=str(exc))
                refused[proposal.id] = str(exc)
                continue
            scaffolded.append(proposal.id)
            receipts.append(_receipt(proposal, written, current, current))
        if scaffolded:
            current = scan_project(root_path)

    receipts_path = ""
    if apply and receipts and active.allows("fix_receipts"):
        receipts_path = append_receipts(root_path, receipts)

    # One hint naming everything this run left out. Receipts are only mentioned
    # to a Pro user: on the free plan the Pro actions are the next step.
    locked_features: list[str] = []
    if locked:
        locked_features.append("apply_real_fixes")
    if not_written and not active.allows("unlimited_scaffolds"):
        locked_features.append("unlimited_scaffolds")
    if apply and receipts and not receipts_path and active.tier == "pro":
        locked_features.append("fix_receipts")

    baseline_scores = dict(baseline.compliance_scores)
    dimension_deltas = {
        dim_id: round(current.compliance_scores.get(dim_id, 0.0) - before, 1)
        for dim_id, before in baseline_scores.items()
    }
    for dim_id, score in current.compliance_scores.items():
        dimension_deltas.setdefault(dim_id, round(score, 1))

    return FixLoopResult(
        project_name=baseline.project_name,
        iterations=iterations if apply else 1,
        baseline_overall=round(baseline.overall_compliance_pct, 1),
        final_overall=round(current.overall_compliance_pct, 1),
        overall_delta=round(current.overall_compliance_pct - baseline.overall_compliance_pct, 1),
        dimension_deltas=dimension_deltas,
        proposals=proposals,
        by_hand=_fixes_by_hand(
            current, proposals, {*skipped_regressions, *unverified, *refused}
        ),
        applied=applied,
        scaffolded=scaffolded,
        skipped_regressions=skipped_regressions,
        unverified=unverified,
        refused=refused,
        locked=locked,
        not_written=not_written,
        already_present=existing,
        pending_scaffolds=list(current.pending_scaffolds),
        tier=active.tier,
        license=active.summary(),
        upgrade_hint=upgrade_hint(locked_features, active),
        receipts=receipts if receipts_path else [],
        receipts_path=receipts_path,
        converged=True,
    )


_PRIORITY_ORDER = {"ship_now": 0, "enterprise_deals": 1, "later_2027": 2}


def _fixes_by_hand(scan: ScanResult, proposals: list[FixProposal], dropped: set[str]) -> list[ManualFix]:
    """The open gaps a person has to close, each with advice written for that gap.

    The plan used to list only what the tool can write. On a real repository
    that was three starter files for twelve gaps, and the worst-scoring area
    had no entry at all. A gap is left out here only when a real fix that is
    still in the plan closes it (``dropped`` holds the ids that were rolled
    back or refused). A starter file closes nothing by itself, so the gaps
    around it stay listed.
    """
    from scanner.founder_triage import _classify_component_bucket, _describe_component

    covered: set[tuple[str, str]] = set()
    for proposal in proposals:
        if proposal.action == "fix" and proposal.id not in dropped:
            covered.update((title, proposal.closes_path) for title in proposal.closes)

    manual: list[ManualFix] = []
    seen: set[tuple[str, str]] = set()
    for comp in scan.components:
        if comp.compliance_impact != "gap":
            continue
        path = comp.file_path or ""
        if (comp.name, path) in covered or (comp.name, "") in covered or (comp.name, path) in seen:
            continue
        seen.add((comp.name, path))
        bucket = _classify_component_bucket(comp)
        _what, _why, effort, _pr_title, fix = _describe_component(comp, bucket, [])
        where = f"{path}:{comp.line_number}" if path and comp.line_number else path
        manual.append(ManualFix(title=comp.name, where=where, priority=bucket, fix=fix, effort=effort))
    manual.sort(key=lambda item: _PRIORITY_ORDER[item.priority])
    return manual


def _scaffold_limit(top_n: int | None, active: License) -> int:
    """How many starter files this run may write."""
    if active.allows("unlimited_scaffolds"):
        return max(0, top_n) if top_n is not None else 1000
    wanted = FREE_SCAFFOLDS_PER_RUN if top_n is None else max(0, top_n)
    return min(wanted, FREE_SCAFFOLDS_PER_RUN)


def _apply_real_fix(
    root: Path, proposal: FixProposal, before: ScanResult
) -> tuple[str, ScanResult | None, FixReceipt | None]:
    """Write one real fix, re-scan and keep it only if it did its job.

    Returns ``(outcome, scan_after, receipt)`` where outcome is ``"applied"``,
    ``"regressed"`` (a score dropped: rolled back), ``"unverified"`` (its gap is
    still reported: rolled back) or the reason the write was refused.
    """
    try:
        written = _write(root, proposal, allow_replace=True)
    except (ValueError, OSError) as exc:
        logger.warning("fix_refused", target=proposal.target_path, error=str(exc))
        return str(exc), None, None
    after = scan_project(root)
    if _regressed_dimensions(dict(before.compliance_scores), after.compliance_scores):
        _undo(written)
        logger.info("fix_rolled_back_regression", proposal=proposal.id)
        return "regressed", None, None
    if any(_has_gap(after, title, proposal.closes_path) for title in proposal.closes):
        _undo(written)
        logger.info("fix_rolled_back_unverified", proposal=proposal.id)
        return "unverified", None, None
    logger.info("fix_applied", proposal=proposal.id)
    return "applied", after, _receipt(proposal, written, before, after)


def _receipt(
    proposal: FixProposal, written: _Written, before: ScanResult, after: ScanResult
) -> FixReceipt:
    from scanner import __version__

    return FixReceipt(
        fix_id=proposal.id,
        title=proposal.title,
        action=proposal.action,
        target_path=proposal.target_path,
        article=proposal.article,
        dimension=proposal.dimension,
        gaps_closed=list(proposal.closes),
        sha256_before=_sha256(written.original),
        sha256_after=_sha256(proposal.content.encode("utf-8")),
        overall_before=round(before.overall_compliance_pct, 1),
        overall_after=round(after.overall_compliance_pct, 1),
        applied_at_utc=datetime.now(UTC).isoformat(timespec="seconds"),
        scanner_version=__version__,
    )


# ── CLI ──────────────────────────────────────────────────────────────────────


def proposal_status(result: FixLoopResult, proposal: FixProposal) -> str:
    """What happened to (or would happen to) one proposal, in plain words."""
    pid = proposal.id
    if pid in result.applied:
        return "applied and verified"
    if pid in result.scaffolded:
        return "starter file written (not evidence until completed)"
    if pid in result.skipped_regressions:
        return "rolled back: it lowered another score"
    if pid in result.unverified:
        return "rolled back: the gap was still reported"
    if pid in result.refused:
        return f"skipped: {result.refused[pid]}"
    if pid in result.locked:
        return "needs a Pro license to apply"
    if pid in result.not_written:
        return f"not written: the free plan writes {FREE_SCAFFOLDS_PER_RUN} starter files per run"
    return "real fix, planned" if proposal.action == "fix" else "starter file, planned"


def _render_markdown(result: FixLoopResult, *, applied_mode: bool) -> str:
    """Render a :class:`FixLoopResult` as a human-readable markdown summary."""
    lines: list[str] = [f"# Fix loop — {result.project_name}", ""]

    if not result.is_ai_system:
        lines.append("**Not an AI system — out of EU AI Act scope.**")
        lines.append("")
        lines.append(
            result.scope_note
            or "No AI/ML/agent signal detected; no remediation proposed."
        )
        return "\n".join(lines)

    mode = "APPLY" if applied_mode else "DRY-RUN (no files written)"
    lines.append(f"Mode: **{mode}**  |  Plan: **{result.license}**")
    lines.append(
        f"Overall: {result.baseline_overall} -> {result.final_overall} "
        f"({result.overall_delta:+.1f})"
    )
    if applied_mode:
        lines.append(
            f"Real fixes applied: {len(result.applied)}  |  Starter files written: {len(result.scaffolded)}  |  "
            f"Rolled back: {len(result.skipped_regressions) + len(result.unverified)}  |  "
            f"Skipped: {len(result.refused)}"
        )
    lines.append("")
    lines.append(f"## Proposals ({len(result.proposals)})")
    for p in result.proposals:
        kind = "fix" if p.action == "fix" else "starter file"
        lines.append(f"- [{proposal_status(result, p)}] **{p.title}** ({p.article}, {kind}) -> `{p.target_path}`")
        lines.append(f"    - {p.change_summary or p.rationale}")
        lines.append(f"    - Check: {p.verification}")
    if not result.proposals:
        lines.append("- Nothing to propose.")
    if result.by_hand:
        labels = {
            "ship_now": "before shipping",
            "enterprise_deals": "for enterprise deals",
            "later_2027": "by 2 Dec 2027",
        }
        lines.append("")
        lines.append(f"## Fixes to make by hand ({len(result.by_hand)})")
        lines.append("No automatic fix covers these gaps. Each one is yours to close:")
        for item in result.by_hand:
            place = f" (`{item.where}`)" if item.where else ""
            lines.append(f"- **{item.title}**{place}, {labels[item.priority]}, {item.effort}")
            lines.append(f"    - {item.fix}")
    if result.already_present:
        lines.append("")
        lines.append(
            "Not proposed because the file already exists: "
            + ", ".join(f"`{path}`" for path in result.already_present)
        )
    if result.pending_scaffolds:
        lines.append("")
        lines.append("## Starter files waiting for you")
        lines.append(
            "These do not count as evidence yet. Wire each one in (or fill in every "
            "`<FILL IN: ...>` line), then delete its `antifragile-harness:scaffold` line:"
        )
        for path in result.pending_scaffolds:
            lines.append(f"- `{path}`")
    if applied_mode:
        improved = {k: v for k, v in result.dimension_deltas.items() if v != 0.0}
        if improved:
            lines.append("")
            lines.append("## Score changes")
            for dim_id, delta in sorted(improved.items(), key=lambda x: -x[1]):
                lines.append(f"- {dim_id}: {delta:+.1f}")
    if result.receipts_path:
        lines.append("")
        lines.append(f"Fix receipts appended to `{result.receipts_path}` ({len(result.receipts)}).")
    if result.upgrade_hint:
        lines.append("")
        lines.append(f"_{result.upgrade_hint}_")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for the ``antifragile-fix`` console script.

    Scans ``path`` (default ``.``) and prints the fix plan. Default is a safe
    dry-run — pass ``--apply`` to write. ``--json`` prints the full
    :class:`FixLoopResult` as JSON; otherwise a markdown summary is printed.
    """
    parser = argparse.ArgumentParser(
        prog="antifragile-fix",
        description="Plan and apply fixes for EU AI Act and AI-security gaps.",
    )
    parser.add_argument("path", nargs="?", default=".", help="Project directory (default: .)")
    parser.add_argument("--apply", action="store_true", help="Write fixes (default: dry-run).")
    parser.add_argument(
        "--top", type=int, default=None,
        help="Starter files to write in one run (free plan: at most 3; Pro: all by default).",
    )
    parser.add_argument("--max-iter", type=int, default=5, help="Max re-plan rounds for real fixes.")
    parser.add_argument(
        "--profile",
        choices=["regulatory", "startup"],
        default="regulatory",
        help="Ranking for starter files: regulatory (default) or startup (live Art. 50 + security first).",
    )
    parser.add_argument("--use-llm", action="store_true", help="Deprecated, ignored (kept for compatibility).")
    parser.add_argument("--json", action="store_true", help="Emit JSON instead of markdown.")
    args = parser.parse_args(argv)

    # CLI mode: only warnings and errors are logged, and they go to stderr, so
    # stdout stays clean for the JSON/markdown payload. Library users keep their
    # own logging config.
    configure_console_logging()

    try:
        result = run_fix_loop(
            args.path,
            top_n=args.top,
            max_iterations=args.max_iter,
            apply=args.apply,
            use_llm=True if args.use_llm else None,
            profile=args.profile,
        )
    except ValueError as exc:
        parser.error(str(exc))
        return 2  # unreachable (parser.error exits) — keeps type-checkers happy

    if args.json:
        print(json.dumps(result.model_dump(), indent=2))
    else:
        print(_render_markdown(result, applied_mode=args.apply))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
