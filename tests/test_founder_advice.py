"""The founder brief's fix advice must be about the gap it sits next to.

On a real repository (legit-ai, December 2026) the brief told a founder to fix
an SSRF by "moving credentials to environment variables", a missing
NetworkPolicy by "adding RBAC checks" and an emotion-recognition notice by
showing a chatbot banner: advice was chosen by area, not by gap. The same scan
also called a risk classifier an emotion-recognition system because its enum
listed the Act's categories.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from scanner.analyzers._base import AnalyzerContext
from scanner.analyzers.article_50_transparency import detect_art50_signals
from scanner.founder_triage import _classify_component_bucket, _describe_component
from scanner.models import DiscoveredComponent

ANALYZERS = Path(__file__).resolve().parents[1] / "scanner" / "analyzers"
LAST_RESORT = "close the gap the title names"


def _gap(title: str, category: str, dims: list[str] | None = None, severity: str = "") -> DiscoveredComponent:
    return DiscoveredComponent(
        name=title, component_type=category, file_path="src/app.py", confidence=0.8,
        compliance_dimensions=dims or [], compliance_impact="gap",
        details={"severity": severity} if severity else {},
    )


def _advice(title: str, category: str, dims: list[str] | None = None) -> tuple[str, str, str, str, str]:
    comp = _gap(title, category, dims)
    return _describe_component(comp, _classify_component_bucket(comp), [])


def _every_gap_an_analyzer_can_raise() -> list[tuple[str, str, list[str]]]:
    """(analyzer, title, dimensions) for each gap finding written in the analyzers' source."""
    found: list[tuple[str, str, list[str]]] = []
    for path in sorted(ANALYZERS.glob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(node, ast.Call):
                continue
            keywords = {kw.arg: kw.value for kw in node.keywords if kw.arg}
            impact = keywords.get("compliance_impact") or keywords.get("impact")
            title = keywords.get("title")
            if title is None or impact is None:
                continue
            if isinstance(impact, ast.Constant) and impact.value != "gap":
                continue
            texts = [
                str(one.value) if isinstance(one, ast.Constant)
                else "".join(str(v.value) if isinstance(v, ast.Constant) else "X" for v in one.values)
                for one in ([title.body, title.orelse] if isinstance(title, ast.IfExp) else [title])
                if isinstance(one, (ast.Constant, ast.JoinedStr))
            ]  # empty for a helper that passes its own `title` argument through
            dims = keywords.get("compliance_dimensions") or keywords.get("dims")
            dim_list = [str(e.value) for e in dims.elts if isinstance(e, ast.Constant)] if isinstance(dims, ast.List) else []
            found += [(path.stem, text, dim_list) for text in texts]
    return found


def test_every_gap_an_analyzer_can_raise_has_its_own_advice() -> None:
    gaps = _every_gap_an_analyzer_can_raise()
    assert len(gaps) > 60, "the source walk should find every analyzer's gaps"
    without = [
        f"{category}: {title}"
        for category, title, dims in gaps
        if LAST_RESORT in _advice(title, category, dims)[4]
    ]
    assert not without, f"add a row to _SPECIFIC_ADVICE for: {without}"


@pytest.mark.parametrize(
    ("title", "category", "must_mention", "must_not_mention"),
    [
        ("MCP tool passes an unvalidated input into an HTTP fetch (SSRF)", "mcp_toolchain", "allowlist of hosts", "credentials"),
        ("No NetworkPolicy defined", "cloudformation_k8s", "NetworkPolicy", "RBAC"),
        ("Emotion / biometric-categorisation surface with no Art. 50(3) exposure notice", "article_50_transparency", "recognises emotions", "C2PA"),
        ("Conversational AI surface with no Art. 50(1) AI-interaction disclosure", "article_50_transparency", "chatting with an AI", "C2PA"),
        ("Synthetic content generated with no Art. 50(2) machine-readable marking", "article_50_transparency", "C2PA", "chatting"),
        ("Silent error swallowing in agent chain", "agent_cascade", "Catch only the errors", "max_iterations"),
        ("No inter-step validation in multi-agent system", "agent_cascade", "Validate each step", "max_iterations"),
        ("No check found between agent or chain steps", "agent_cascade", "Validate each step", "max_iterations"),
        ("No step limit found for the agent or chain", "agent_cascade", "max_steps", "Validate each step"),
        ("Agent or chain called in a loop without a limit", "agent_cascade", "max_steps", "Validate each step"),
        (".env file not in .gitignore", "security_controls", ".gitignore", "eval"),
        ("Missing USER directive", "cicd_dockerfile", "non-root user", ".mcp.json"),
        ("No explicit permissions: key", "cicd_dockerfile", "permissions:", "Dockerfile"),
        ("Unsafe model loading: torch.load (pickle-based, unsafe)", "ai_frameworks", "safetensors", "RBAC"),
        ("Model name uses floating alias (no date snapshot)", "runtime_drift", "dated model snapshot", "Dockerfile"),
        ("Referenced custom security scan instructions file missing", "claude_code_security", "instructions file", "bypassPermissions"),
        ("runAsNonRoot not set on api", "cloudformation_k8s", "runAsNonRoot", "RBAC"),
        ("Provider region is not EU (us-east-1)", "terraform", "EU region", "RBAC"),
    ],
)
def test_advice_is_about_the_gap(title: str, category: str, must_mention: str, must_not_mention: str) -> None:
    what, _why, _effort, _pr, fix = _advice(title, category, ["security"])
    assert must_mention in fix, fix
    assert must_not_mention not in fix, fix
    assert what.startswith(title), "the gap is still named first"


def test_art50_gaps_keep_the_live_deadline_as_their_reason() -> None:
    _what, why, *_ = _advice("Conversational AI surface with no Art. 50(1) AI-interaction disclosure", "article_50_transparency")
    assert "2 Aug 2026" in why


def test_a_finding_from_another_tool_is_not_given_our_wording() -> None:
    """An ingested SSRF finding is about someone's web handler, not an MCP tool."""
    comp = _gap("MCP tool SSRF in fetch_page", "external_security_sarif", ["security"], severity="high")
    what, *_rest, fix = _describe_component(comp, _classify_component_bucket(comp), [])
    assert "an MCP tool fetches a URL" not in what and "allowlist of hosts" not in fix


def test_an_unknown_gap_gets_honest_advice_not_a_guess() -> None:
    for category, dims in (("security_controls", ["security"]), ("something_new", ["access_control"])):
        fix = _advice("A check nobody has written advice for", category, dims)[4]
        assert LAST_RESORT in fix
        assert "eval" not in fix and "RBAC" not in fix


def test_a_missing_review_instructions_file_is_not_a_ship_blocker() -> None:
    comp = _gap("Referenced custom security scan instructions file missing", "claude_code_security", ["security"])
    assert _classify_component_bucket(comp) == "enterprise_deals"
    risky = _gap("Overprivileged Claude Code permissions configuration", "claude_code_security", ["security"])
    assert _classify_component_bucket(risky) == "ship_now"


# ─── Naming a category is not performing it ─────────────────────────────────

TAXONOMY = '''from enum import Enum


class TransparencyTrigger(str, Enum):
    EMOTION_RECOGNITION = "emotion_recognition"
    BIOMETRIC_CATEGORISATION = "biometric_categorisation"


def triggers(answers: dict) -> list[TransparencyTrigger]:
    found = []
    if answers.get("reads_faces"):
        found.append(TransparencyTrigger.EMOTION_RECOGNITION)
        found.append(TransparencyTrigger.BIOMETRIC_CATEGORISATION)
    return found
'''

REAL_SURFACE = '''from deepface import DeepFace


def mood(frame):
    return DeepFace.analyze(frame, actions=["emotion"])
'''


def _signals(source: str):
    return detect_art50_signals(AnalyzerContext(files={"app/module.py": source}, file_list=["app/module.py"]))


def test_listing_the_acts_categories_is_not_an_emotion_recognition_surface() -> None:
    assert not _signals(TAXONOMY).emotion.present


def test_code_that_reads_emotions_is_still_a_surface() -> None:
    assert _signals(REAL_SURFACE).emotion.present
    assert _signals("def detect_emotion_from_face(img):\n    return emotion_recognition_model.predict(img)\n").emotion.present


def test_reading_a_field_named_after_a_category_is_not_a_surface() -> None:
    source = "def check(context):\n    if context.biometric_categorisation and context.intent == 'marketing':\n        return 'review'\n"
    assert not _signals(source).emotion.present


DASHBOARD_PAGE = """export function Art50Page() {
  return <Card title="Emotion recognition / biometric categorisation (Art. 50(3))">
    <p>We explain when a deep-fake label or a press release disclosure is required.</p>
  </Card>;
}
"""

EMOTION_FRONTEND = """import { detectEmotionFromFace } from './emotion-recognition';

export async function analyse(frame) {
  return detectEmotionFromFace(frame);
}
"""


def _ts_signals(source: str):
    return detect_art50_signals(AnalyzerContext(files={"web/src/page.tsx": source}, file_list=["web/src/page.tsx"]))


def test_a_page_that_explains_the_rules_is_not_the_surface_they_cover() -> None:
    signals = _ts_signals(DASHBOARD_PAGE)
    assert not signals.emotion.present
    assert not signals.deepfake.present
    assert not signals.ai_text.present


def test_front_end_code_that_calls_emotion_recognition_is_a_surface() -> None:
    assert _ts_signals(EMOTION_FRONTEND).emotion.present


def test_a_chat_front_end_is_still_found_from_its_copy() -> None:
    page = "export function Chat() {\n  return <Input placeholder=\"Ask the assistant anything\" />;\n}\n"
    assert _ts_signals(page).chat.present
