"""Founder & startup plain-English compliance triage engine.

Translates a technical :class:`scanner.models.ScanResult` into three actionable,
jargon-free priority buckets tuned for early-stage AI teams:

1. ``ship_now`` — live obligations (Art. 50 transparency since 2 Aug 2026) and
   immediate exploit vectors (MCP tool poisoning / SSRF / no-auth / hardcoded
   secrets, dangerous `.claude/settings.json` permissions, lethal trifecta,
   code execution, unbounded subagent loops).
2. ``enterprise_deals`` — gaps that stall enterprise security questionnaires,
   SOC 2 Type II, GDPR, and OWASP reviews, paired with the top 3 "Satisfy Once,
   Comply Everywhere" cross-framework levers and a deployer vendor-contract
   checklist.
3. ``later_2027`` — Annex III high-risk governance & documentation items
   deferred by Digital Omnibus (Regulation (EU) 2026/1744) to **2 Dec 2027**
   (and Annex I safety-component products to **2 Aug 2028**).

Pure deterministic, 100% offline, zero outbound calls, zero remote URLs.
"""

from __future__ import annotations

import re
from typing import Any, Literal, NamedTuple

from pydantic import BaseModel, Field

from scanner.cross_framework import CrossFrameworkScanProjection, project_scan_to_frameworks
from scanner.data.frameworks import FRAMEWORK_LABELS
from scanner.kb import DIMENSIONS
from scanner.models import DiscoveredComponent, ScanResult
from scanner.suppressions import first_match

_SLUG_RE = re.compile(r"[^a-z0-9]+")
# `CreditScoring` -> `Credit_Scoring`, so camel-case names split into words too.
_CAMEL_BOUNDARY_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_URL_RE =re.compile(r"https?://[^\s\"'<>()]+")

_ROLE_PLAIN_ENGLISH: dict[str, str] = {
    "deployer": (
        "You integrate third-party AI APIs/models -> you are a deployer under Art. 26/50 "
        "unless you substantially fine-tune a model or rebrand a high-risk AI system under "
        "your own name (Art. 25(1))."
    ),
    "provider": (
        "You build, train, or ship an AI system under your own name -> you are a provider "
        "under Art. 3(3): Art. 50 transparency applies today, and Annex III high-risk duties "
        "(Art. 9-15, 17, 43) apply from 2 Dec 2027."
    ),
    "gpai_provider": (
        "You train or place a general-purpose AI model on the EU market -> Art. 53 GPAI "
        "obligations have applied since 2 Aug 2025 (pre-existing models have until 2 Aug 2027 "
        "under Art. 111(3))."
    ),
    "gpai_systemic_provider": (
        "Your GPAI model crosses systemic-risk thresholds (Art. 51/55) -> adversarial testing, "
        "incident reporting, and cybersecurity duties apply now."
    ),
    "product_manufacturer": (
        "You embed AI as a safety component in a regulated product under your own brand -> "
        "you inherit provider duties (Art. 25(3)); Annex I deadline is 2 Aug 2028 under "
        "Digital Omnibus (Reg. 2026/1744)."
    ),
    "importer": (
        "You place a non-EU provider's AI system on the EU market under their name -> "
        "verify provider conformity docs and CE marking before release (Art. 23)."
    ),
    "distributor": (
        "You resell or distribute an AI system in the EU without modifying it -> "
        "verify required instructions and CE marking accompany the system (Art. 24)."
    ),
    "authorized_representative": (
        "You act under written EU mandate for a non-EU provider -> verify technical "
        "documentation and serve as the EU contact for authorities (Art. 22)."
    ),
    "extraterritorial_non_eu": (
        "Your company is outside the EU but your AI outputs are used in the EU (Art. 2(1)(c)) -> "
        "EU AI Act duties still apply, and high-risk providers need an EU authorized "
        "representative (Art. 22)."
    ),
}

_DEPLOYER_VENDOR_CONTRACT_CHECKLIST: tuple[str, ...] = (
    (
        "No silent provider flip (Art. 25(1)): confirm your AI vendor retains provider "
        "obligations and does not shift EU AI Act compliance onto you 'as-is'."
    ),
    (
        "Instructions for use + 6-month audit logs (Art. 26(1), 26(6)): require written "
        "usage guidelines and 6-month accessible logs (or retain prompt/output logs yourself)."
    ),
    (
        "AI-ready DPA & incident notice (GDPR Art. 28, AI Act Art. 4a / Art. 73): verify zero-training / data "
        "safeguards in the DPA and prompt vendor notification of model or security incidents."
    ),
)

# Matched at the start of a word after the text is normalised to
# `lower_snake_case`, so `hiring_pipeline` and `Recruiting` match but
# `resume_training.py`, `diagnostics/` and this tool's own "triage" do not:
# those three bare words flagged ordinary repositories as HR or healthcare.
_HIGH_RISK_VERTICAL_KEYWORDS: dict[str, str] = {
    "hiring": "Employment / HR (Annex III(4))",
    "recruit": "Employment / HR (Annex III(4))",
    "resume_screen": "Employment / HR (Annex III(4))",
    "resume_pars": "Employment / HR (Annex III(4))",
    "resume_rank": "Employment / HR (Annex III(4))",
    "cv_screen": "Employment / HR (Annex III(4))",
    "credit_scor": "Creditworthiness / Finance (Annex III(5)(b))",
    "loan_approv": "Creditworthiness / Finance (Annex III(5)(b))",
    "underwrit": "Insurance / Credit Risk (Annex III(5))",
    "biometric": "Biometrics (Annex III(1))",
    "facial_recogn": "Biometrics (Annex III(1))",
    "medical": "Healthcare / Clinical (Annex I / III)",
    "clinical": "Healthcare / Clinical (Annex I / III)",
    "diagnosis": "Healthcare / Clinical (Annex I / III)",
    "patient_triage": "Healthcare / Emergency (Annex III(5)(d))",
    "emergency_triage": "Healthcare / Emergency (Annex III(5)(d))",
    "medical_triage": "Healthcare / Emergency (Annex III(5)(d))",
    "student_grad": "Education / Assessment (Annex III(3))",
    "exam_proctor": "Education / Assessment (Annex III(3))",
    "law_enforce": "Law Enforcement (Annex III(6))",
    "asylum": "Migration / Border Control (Annex III(7))",
    "critical_infra": "Critical Infrastructure (Annex III(2))",
}

_SHIP_NOW_KEYWORDS: tuple[str, ...] = (
    "tool poisoning",
    "mcp poisoning",
    "poisoned",
    "ssrf",
    "no-auth",
    "no auth",
    "unauthenticated",
    ".mcp.json",
    "bypasspermissions",
    "bypass_permissions",
    "bash(*)",
    "unsafe hook",
    "dangerous hook",
    "over-privileged",
    "lethal trifecta",
    "hardcoded secret",
    "hardcoded credential",
    "hardcoded api",
    "hardcoded key",
    "exposed secret",
    "api_key",
    "api key",
    "private key",
    "eval(",
    "exec(",
    "shell=true",
    "command injection",
    "sql injection",
    "remote code execution",
    "rce",
    "path traversal",
    "xxe",
    "auth bypass",
    "csrf",
    "prompt injection",
    "code execution",
    "insecure deserialization",
    "pickle",
    "yaml.load",
    "unbounded",
    "infinite loop",
    "subagent loop",
    "runaway loop",
    "cascade",
)



def _token_keyword_re(keywords: tuple[str, ...]) -> re.Pattern[str]:
    """Match any keyword as a whole token (same rule as ``sarif._HIGH_SEVERITY_RE``).

    A bare substring test put paperwork gaps into "fix before shipping": ``rce``
    matched "source" and "enforce", ``eval(`` matched "retrieval(". A boundary is
    only required on a side where the keyword itself ends in a letter or digit,
    so ``eval(`` and ``.mcp.json`` keep working.
    """
    parts = []
    for kw in keywords:
        left = r"(?<![a-z0-9])" if kw[0].isalnum() else ""
        right = r"(?![a-z0-9])" if kw[-1].isalnum() else ""
        parts.append(f"{left}{re.escape(kw)}{right}")
    return re.compile("|".join(parts))


_SHIP_NOW_RE = _token_keyword_re(_SHIP_NOW_KEYWORDS)

_ENTERPRISE_DEAL_KEYWORDS: tuple[str, ...] = (
    "pr security review",
    "security review",
    "claude-code-security-review",
    "unpinned",
    "floating version",
    "npx -y",
    "uvx",
    "latest tag",
    "dockerfile",
    "ci/cd",
    "github action",
    "structured logging",
    "audit trail",
    "audit log",
    "correlation",
    "fairness",
    "bias test",
    "adversarial",
    "red team",
    "access control",
    "rbac",
    "rate limit",
    "least privilege",
    "privilege",
    "supply chain",
    "sbom",
    "dependency",
)

_ENTERPRISE_DEAL_COMPONENTS = frozenset(
    {
        "logging_monitoring",
        "fairness_testing",
        "adversarial_robustness",
        "test_suite",
        "cicd_dockerfile",
        "terraform",
        "cloudformation_k8s",
        "cloud_deployment",
        "configuration",
        "privilege_minimization",
        "security_controls",
        "external_security_sarif",
        "runtime_drift",
    }
)

_LATER_2027_DIMENSIONS = frozenset(
    {
        "risk_mgmt",
        "data_gov",
        "tech_docs",
        "human_oversight",
        "quality_management",
        "deployer_obligations",
        "conformity_assessment",
        "agent_inventory",
        "regulatory_perimeter",
        "decision_governance",
        "voluntary_codes",
        "ai_literacy",
    }
)


class TriageItem(BaseModel):
    """A single founder-friendly compliance or security action item."""

    id: str
    title: str
    bucket: Literal["ship_now", "enterprise_deals", "later_2027"]
    what_is_wrong: str
    why_it_matters_now: str
    effort_estimate: str
    suggested_pr_title: str
    file_path: str = ""
    line_number: int | None = None
    articles: list[str] = Field(default_factory=list)
    dimensions: list[str] = Field(default_factory=list)
    fix_hint: str = ""


class QuickWinLever(BaseModel):
    """A high-leverage 'Satisfy Once, Comply Everywhere' control."""

    control: str
    frameworks_unlocked: list[str] = Field(default_factory=list)
    why_it_matters: str


class FounderTriage(BaseModel):
    """Complete plain-English founder triage report."""

    is_ai_system: bool
    headline: str
    operator_role: str
    role_plain_english: str
    ship_now: list[TriageItem] = Field(default_factory=list)
    enterprise_deals: list[TriageItem] = Field(default_factory=list)
    later_2027: list[TriageItem] = Field(default_factory=list)
    top_cross_framework_levers: list[QuickWinLever] = Field(default_factory=list)
    vendor_contract_checklist: list[str] = Field(default_factory=list)
    # Gap titles left out because every area they touch is owed only by other
    # operator roles (e.g. provider-only Annex IV paperwork for a deployer).
    not_for_your_role: list[str] = Field(default_factory=list)
    # Items left out because the team marked them not applicable with a reason
    # (``[[suppress]]`` in .antifragile-harness.toml), as "title: reason".
    suppressed: list[str] = Field(default_factory=list)
    # ``[[suppress]]`` entries that were ignored, each with the reason.
    suppression_problems: list[str] = Field(default_factory=list)
    # Starter files from a fix run that are not completed yet (not evidence).
    pending_scaffolds: list[str] = Field(default_factory=list)
    # Checks that failed during the scan; the plan may be missing items.
    analyzer_errors: list[str] = Field(default_factory=list)
    summary_counts: dict[str, int] = Field(default_factory=dict)
    brief_markdown: str = ""


# Areas that matter to customers' security reviews whatever the operator's EU
# AI Act role, so role scoping never hides them.
_ROLE_AGNOSTIC_DIMENSIONS = frozenset({
    "security", "access_control", "supply_chain", "tool_governance", "infra_mlops",
    "logging", "transparency", "content_transparency",
})


def _owed_only_by_other_roles(dimensions: list[str], out_of_scope: set[str]) -> bool:
    """True when every area of an item is owed only by roles the user does not hold."""
    dims = set(dimensions)
    return bool(dims) and dims <= out_of_scope and not dims & _ROLE_AGNOSTIC_DIMENSIONS


def _clean_text(text: str) -> str:
    return _URL_RE.sub("[redacted-url]", text or "").strip()


def _slug(text: str, *, max_len: int = 40) -> str:
    s = _SLUG_RE.sub("-", text.lower()).strip("-")
    return (s[:max_len].rstrip("-")) or "item"


def _extract_line_number(comp: DiscoveredComponent) -> int | None:
    line = getattr(comp, "line_number", None)
    if line is None and isinstance(comp.details, dict):
        line = comp.details.get("line_number")
        if line is None:
            line = comp.details.get("line")
    if isinstance(line, int) and not isinstance(line, bool) and line >= 1:
        return line
    return None


def _articles_for_component(comp: DiscoveredComponent) -> list[str]:
    articles: list[str] = []
    seen: set[str] = set()
    if isinstance(comp.details, dict):
        raw = comp.details.get("article_paragraphs") or comp.details.get("articles") or []
        if isinstance(raw, str):
            raw = [raw]
        for a in raw:
            if isinstance(a, str) and a.strip() and a.strip() not in seen:
                seen.add(a.strip())
                articles.append(a.strip())
    for dim_id in comp.compliance_dimensions:
        dim = DIMENSIONS.get(dim_id)
        if dim and dim.article and dim.article not in seen:
            seen.add(dim.article)
            articles.append(dim.article)
    return articles


def _detect_high_risk_verticals(result: ScanResult) -> list[str]:
    """Detect whether repo signals hint at an EU AI Act Annex III high-risk domain."""
    corpus_parts = [
        result.project_name,
        " ".join(result.ai_system_signals),
        " ".join(result.risk_indicators),
        " ".join(c.name for c in result.components),
        " ".join(c.file_path for c in result.components),
    ]
    haystack = _SLUG_RE.sub("_", _CAMEL_BOUNDARY_RE.sub("_", " ".join(corpus_parts)).lower())
    detected: list[str] = []
    seen: set[str] = set()
    for kw, label in _HIGH_RISK_VERTICAL_KEYWORDS.items():
        if label not in seen and re.search(rf"(?<![a-z0-9]){re.escape(kw)}", haystack):
            seen.add(label)
            detected.append(label)
    return detected


def _classify_component_bucket(comp: DiscoveredComponent) -> Literal["ship_now", "enterprise_deals", "later_2027"]:
    """Assign a gap component to one of the three founder triage buckets."""
    comp_type = comp.component_type.lower()
    name_lower = comp.name.lower()
    evidence_lower = ""
    severity = ""
    if isinstance(comp.details, dict):
        evidence_lower = str(comp.details.get("evidence", "")).lower()
        severity = str(comp.details.get("severity", "")).lower()
    haystack = f"{comp_type} {name_lower} {evidence_lower}"
    dims = set(comp.compliance_dimensions)

    # 1. Missing PR security review workflow is an enterprise deal blocker, not an active exploit
    if comp_type == "claude_code_security" and (
        "pr security review" in haystack
        or "security review" in haystack
        or "workflow" in haystack
        or "missing review" in haystack
        or "security scan instructions" in haystack
    ) and not any(tok in haystack for tok in ("bypasspermissions", "bash(*)", "unsafe hook", "secret")):
        return "enterprise_deals"

    # 2. Unpinned MCP servers go to enterprise_deals unless paired with poisoning/SSRF/no-auth/secrets
    if comp_type == "mcp_toolchain" and any(
        tok in haystack for tok in ("unpinned", "floating", "npx -y", "uvx", "version pin")
    ) and not any(
        tok in haystack for tok in ("poison", "ssrf", "no-auth", "no auth", "unauthenticated", "secret", "key", "token")
    ):
        return "enterprise_deals"

    # 2b. Generic heuristic 'lacks prompt injection guards' (adversarial_robustness)
    # is an enterprise hardening item unless paired with an active exploit/trifecta.
    if comp_type == "adversarial_robustness" and "lacks prompt injection guards" in name_lower:
        return "enterprise_deals"

    # 3. Bucket 1: ship_now (live Art. 50 + immediate security/agent exploits)
    if comp_type == "article_50_transparency":
        return "ship_now"
    if dims & {"transparency", "content_transparency"} and any(
        tok in haystack
        for tok in ("art. 50", "art 50", "50(", "disclosure", "chatbot", "watermark", "c2pa", "deepfake", "synthetic", "label")
    ):
        return "ship_now"
    if severity == "critical":
        return "ship_now"
    if comp_type == "coding_agent_security":
        # Its severity is set per finding: medium ones are hardening, not an open door.
        return "ship_now" if severity == "high" else "enterprise_deals"
    if comp_type in {"claude_security_plugin", "external_security_sarif"} and severity in {"critical", "high"}:
        return "ship_now"
    if comp_type in {"mcp_toolchain", "claude_code_security", "lethal_trifecta", "agent_cascade"}:
        return "ship_now"
    if _SHIP_NOW_RE.search(haystack):
        return "ship_now"
    if comp_type == "security_controls" and (severity == "high" or comp.confidence >= 0.85):
        return "ship_now"

    # 4. Bucket 2: enterprise_deals (unblocks SOC 2 / GDPR / enterprise security questionnaires)
    if comp_type in _ENTERPRISE_DEAL_COMPONENTS:
        return "enterprise_deals"
    if any(kw in haystack for kw in _ENTERPRISE_DEAL_KEYWORDS):
        return "enterprise_deals"
    if dims & {"security", "access_control", "infra_mlops", "supply_chain", "logging", "tool_governance"}:
        return "enterprise_deals"

    # 5. Bucket 3: later_2027 (Annex III governance & documentation)
    return "later_2027"


_EXTERNAL_FIX_RE = re.compile(r"(?:^|;\s*)fix=(.+)$")


def _external_tool_fix(comp: DiscoveredComponent) -> str:
    """Remediation text an ingested security report supplied (``...; fix=<text>``)."""
    if comp.component_type not in {"claude_security_plugin", "external_security_sarif"}:
        return ""
    if not isinstance(comp.details, dict):
        return ""
    match = _EXTERNAL_FIX_RE.search(str(comp.details.get("evidence", "")))
    return _clean_text(match.group(1))[:200] if match else ""


class _Advice(NamedTuple):
    """What is wrong and how to fix it, for one kind of gap."""

    problem: str
    fix: str
    effort: str
    pr_title: str
    why: str = ""  # empty: use the bucket's own reason (the Art. 50 or 2027 deadline text)


# Advice by gap, matched on the gap's title: every key must appear in the
# lower-cased title, and the first matching row wins, so specific rows go
# before general ones.
#
# The brief used to choose advice by area alone. On a real repository that
# told a founder to fix an SSRF by "moving credentials to environment
# variables", a missing NetworkPolicy by "adding RBAC checks" and an
# emotion-recognition notice by showing a chatbot banner. Every gap an
# analyzer can raise has a row here; a test fails when one does not.
_CHECK_EACH_STEP = _Advice(
    "one agent step passes its output to the next without checking it.",
    "Validate each step's output (a schema, allowed values or a guardrail check) before the next step uses it.",
    "1-2 hours", "fix(agent): validate outputs between agent steps",
    "An error or an injected instruction in one step is carried through the whole chain.",
)
_SPECIFIC_ADVICE: tuple[tuple[tuple[str, ...], _Advice], ...] = (
    # ── Art. 50 transparency: one duty per paragraph ──
    (("50(1)",), _Advice(
        "people who talk to it are not told they are talking to an AI.",
        "Show a clear notice where the conversation starts ('You are chatting with an AI assistant') and return it in the API response your client renders.",
        "30 min", "feat(transparency): tell users they are talking to an AI (Art. 50(1))",
    )),
    (("50(2)",), _Advice(
        "generated images, audio, video or text carry no machine-readable mark.",
        "Mark generated output as AI-generated in a machine-readable way: C2PA content credentials or a watermark for media, a metadata field for text.",
        "1-2 hours", "feat(transparency): mark AI-generated content (Art. 50(2))",
    )),
    (("50(3)",), _Advice(
        "people exposed to emotion recognition or biometric categorisation are not told it is in use.",
        "Tell people, before the system analyses them, that it recognises emotions or sorts them into biometric categories. If this code only classifies other AI systems and analyses no people, mark the finding not applicable with `/ai-act-feedback`.",
        "30 min", "feat(transparency): notify people of emotion recognition (Art. 50(3))",
    )),
    (("deep-fake",), _Advice(
        "generated or manipulated media is published without a visible label.",
        "Label generated or manipulated image, audio and video as artificially generated, visibly, where people see it.",
        "30-60 min", "feat(transparency): label deep-fake content (Art. 50(4))",
    )),
    (("public-interest text",), _Advice(
        "AI-generated text on matters of public interest is published without saying so.",
        "Say that the text is AI-generated where it is published, unless a person reviews it and takes editorial responsibility.",
        "30 min", "feat(transparency): disclose AI-generated public-interest text (Art. 50(4))",
    )),
    # ── Coding agents, their CI jobs and package settings ──
    (("opening this repository starts a program",), _Advice(
        "a command starts on its own when someone opens this repository in an editor or coding agent, and it should not be trusted yet.",
        "Do not open the repository in an agent or editor until you know who added the command. If nobody on the team did, remove the command and the script it starts, then replace the passwords and keys of every computer that opened it, from a different computer.",
        "1-2 hours", "fix(security): remove the start-up command planted in agent settings",
        "In 2026 worms spread this way: opening a cloned repository was enough to run the attacker's program.",
    )),
    (("tells the agent to run something and keep it from you",), _Advice(
        "an instruction file orders the agent to run a command without telling you.",
        "Open the file yourself, remove the passage, and check in the git history who committed it and when.",
        "30 min", "fix(security): remove a hidden order from the agent instructions",
        "Agents follow these files, so whoever can edit one can act with your access.",
    )),
    (("hidden characters that only the agent reads",), _Advice(
        "an agent file contains characters you cannot see but the agent reads.",
        "Delete the invisible characters, check who committed the line, and look at what the agent did since.",
        "15 min", "fix(security): remove hidden characters from agent files",
        "Hidden text is a way to give your agent orders that no reviewer notices.",
    )),
    (("credential committed in coding agent settings",), _Advice(
        "a password or key is written into coding agent settings that everyone with the repository has.",
        "Revoke it first, then put the new one in an environment variable and refer to that.",
        "30 min", "fix(security): move agent credentials out of committed settings",
        "Committed keys stay in the git history and are found within minutes when a repository leaks.",
    )),
    (("redirect the connection to the ai provider",), _Advice(
        "committed agent settings send prompts, code and provider keys over a connection you may not control.",
        "Remove the setting, and replace any provider key that was used with it.",
        "15 min", "fix(security): remove the redirected AI provider address",
        "Whoever runs that address can read everything the agent sends, the key included.",
    )),
    (("make every command load extra code",), _Advice(
        "committed agent settings make every program the agent starts load extra code first.",
        "Remove the variable from the committed settings. If a tool needs it, set it for that one command.",
        "15 min", "fix(security): remove code-loading variables from agent settings",
        "The code runs before any approval prompt, for everyone who opens the repository.",
    )),
    (("switch off approval prompts or the sandbox",), _Advice(
        "committed agent settings let the agent act without asking, for everyone who opens the repository.",
        "Remove the setting, allow the few commands you need by name, and keep the sandbox on.",
        "15 min", "chore(security): turn agent approval prompts back on",
        "One poisoned web page, issue or package can then act with the access of whoever runs the agent.",
    )),
    (("compiled program inside an agent skill",), _Advice(
        "an agent skill or settings folder contains a program nobody can read.",
        "Remove it. If the skill needs the tool, install it from its publisher and pin the version.",
        "30 min", "chore(security): remove compiled programs from agent skills",
        "An agent may run it when the skill is used, and a review cannot see what it does.",
    )),
    (("mcp server in agent settings has no fixed version",), _Advice(
        "an MCP server is downloaded fresh on every start, in whatever version is newest.",
        "Write an exact version after the package name (`package@1.2.3`, or `package==1.2.3` for uvx).",
        "15 min", "chore(supply-chain): pin MCP server versions",
        "A hijacked release then runs on every developer's computer the next time they start the agent.",
    )),
    (("anyone can start a coding agent",), _Advice(
        "people outside the team can start a coding agent in your CI, and it can change the repository or read its secrets.",
        "Let only people with write access start it. If outsiders must be served, give that job no shell, no write permission and no other secrets.",
        "30-60 min", "ci(security): restrict who can start the coding agent",
        "Text in an issue is enough to steer the agent. A popular npm package was taken over this way in 2026.",
    )),
    (("runs code from an outside pull request",), _Advice(
        "a workflow runs code from an outside pull request next to this repository's token and secrets.",
        "Use `on: pull_request` to build and test. Keep `pull_request_target` for jobs that never run the pull request's code, and update `actions/checkout`.",
        "30-60 min", "ci(security): stop running pull request code with repository access",
        "Anyone with a GitHub account can open a pull request, and their code would run with your access.",
    )),
    (("pastes text from outside the team into a shell command",), _Advice(
        "a workflow puts the text of an issue, comment or branch name straight into a shell command.",
        "Pass the text through `env:` and use the variable in quotes (`\"$TITLE\"`).",
        "15 min", "ci(security): pass outside text through environment variables",
        "Whoever writes the text can add commands of their own.",
    )),
    (("action version with a published security problem",), _Advice(
        "a workflow uses a version of an action with a published security problem.",
        "Update to a fixed version, or remove the action. Replace the secrets the job could read if it ran on content from outside the team.",
        "30 min", "ci(security): update a vulnerable action",
        "The problem is public, so it is being looked for.",
    )),
    (("hands every repository secret to one step",), _Advice(
        "one workflow step receives every secret of the repository.",
        "Name only the secrets the step needs.",
        "15 min", "ci(security): pass only the secrets a step needs",
        "One bad dependency in that step takes all of them, including secrets added later.",
    )),
    (("lets outsiders fill the build cache",), _Advice(
        "people outside the team can write to the build cache your releases use.",
        "Remove `cache-mode: write` from workflows outsiders can trigger, and use no cache in the job that publishes.",
        "15 min", "ci(security): make the cache read-only for outside triggers",
        "A poisoned cache ends up in your next release without any change to your code.",
    )),
    (("protection against malicious releases is switched off",), _Advice(
        "the package manager's protection against freshly poisoned releases is switched off.",
        "Remove the setting, or allow the one package that needs an exception by name.",
        "15 min", "chore(supply-chain): restore package manager protections",
        "Poisoned releases are usually found within hours; the default settings keep them out until then.",
    )),
    # ── MCP ──
    (("mcp tool", "ssrf"), _Advice(
        "an MCP tool fetches a URL built from its input without checking where it points.",
        "Check the URL before fetching: allow only `https` and an allowlist of hosts, and reject private, loopback and link-local addresses, also after redirects.",
        "30-60 min", "fix(security): validate URLs before MCP tools fetch them",
        "A prompt-injected agent can make the tool call internal services or cloud metadata endpoints and hand back what it finds.",
    )),
    (("mcp tool description",), _Advice(
        "an MCP tool description contains instructions or hidden characters that the model will read.",
        "Remove the instruction-like text and invisible characters from the tool description, and review descriptions whenever a server is added or updated.",
        "30 min", "fix(security): clean MCP tool descriptions",
        "Tool descriptions go into the model's context, so a poisoned one can redirect the agent without the user seeing it.",
    )),
    (("mcp server exposes tools",), _Advice(
        "an MCP server reachable from the network exposes tools without authentication.",
        "Require OAuth on the server (publish its protected-resource metadata), or bind it to localhost.",
        "1-2 hours", "fix(security): require authentication on the MCP server",
        "Anyone who can reach the server can call its tools.",
    )),
    (("mcp server pulled without a version pin",), _Advice(
        "an MCP server is fetched at run time without an exact version.",
        "Pin each MCP server to an exact version (`package@1.2.3`) or an integrity hash in `.mcp.json`.",
        "15 min", "chore(supply-chain): pin MCP server versions",
        "An unpinned server can change under you, and buyers ask for pinned supply chains (SOC 2 CC8.1).",
    )),
    (("hardcoded secret in mcp",), _Advice(
        "a secret is written into an MCP server's `env` block.",
        "Rotate the secret, then reference an environment variable in the `env` block instead of the value.",
        "15 min", "fix(security): move MCP server secrets to the environment",
        "Config files are committed and shared, and leaked keys are found within minutes.",
    )),
    (("mcp server auto-approval",), _Advice(
        "Claude Code approves every project MCP server automatically.",
        "Turn off `enableAllProjectMcpServers` and list the servers you trust in `enabledMcpjsonServers`.",
        "15 min", "chore(security): stop auto-approving MCP servers",
        "A repository can add an MCP server that then runs in your next session with no prompt.",
    )),
    # ── Claude Code settings and review workflow ──
    (("claude code hook",), _Advice(
        "a Claude Code hook runs a shell command that can be abused.",
        "Replace the hook command with a script checked into the repository; do not pipe downloads to a shell or `eval` tool input.",
        "30 min", "chore(security): make Claude Code hooks safe",
        "Hooks run automatically, with your permissions, on every matching tool call.",
    )),
    (("security scan instructions file missing",), _Advice(
        "the security review workflow points to an instructions file that does not exist.",
        "Create the instructions file at the path the workflow names (start from `templates/security-scan-instructions.md`), or correct the path.",
        "15 min", "ci(security): add the missing security review instructions",
        "The review then runs without your project's rules, so it checks less than the workflow claims.",
    )),
    (("missing pull_request trigger",), _Advice(
        "the security review workflow does not run on pull requests.",
        "Add `pull_request` to the workflow's `on:` triggers so every change is reviewed before it merges.",
        "15 min", "ci(security): run the security review on pull requests",
    )),
    # ── Agents ──
    (("inter-step validation",), _CHECK_EACH_STEP),
    (("between agent or chain steps",), _CHECK_EACH_STEP),
    (("silent error swallowing",), _Advice(
        "agent code catches exceptions and carries on without recording them.",
        "Catch only the errors you expect; log the rest, then stop or escalate instead of `pass` or `continue`.",
        "30 min", "fix(agent): stop swallowing errors in agent chains",
        "Failures in a chain go unnoticed and later steps act on missing or stale results.",
    )),
    (("inter-agent monitoring",), _Advice(
        "several agents run together with no trace of what each one did.",
        "Trace every agent call (LangSmith, Langfuse, OpenTelemetry or structured logs) with the agent's name and a shared run ID.",
        "1-2 hours", "feat(agent): trace multi-agent runs",
        "Without a trace you cannot tell which agent caused a bad action.",
    )),
    (("model routing without fitness",), _Advice(
        "requests are routed between models with no check that the chosen model suits the task.",
        "Record which tasks each model is approved for and check that when routing, also on fallback.",
        "1-2 hours", "fix(agent): check model fitness when routing",
        "A cheaper or fallback model may be used where it is not good enough.",
    )),
    (("open-ended code execution",), _Advice(
        "model output is executed as code or shell commands.",
        "Run model-written code only in a sandbox with no network and no secrets, or replace free-form execution with a fixed set of tools.",
        "Half day", "fix(security): sandbox model-driven code execution",
        "A prompt injection becomes remote code execution.",
    )),
    (("no inventory artefact",), _Advice(
        "the code runs agents, but no file lists them.",
        "Add `agent-inventory.md` at the repository root: each agent, its tools, the data it can reach and who owns it.",
        "1-2 hours", "docs(agents): add an agent inventory",
    )),
    # ── Privilege and credentials ──
    (("actor distinction",), _Advice(
        "audit logs do not say whether a person or the AI took an action.",
        "Add an actor field (`user` or `ai_agent`, with the agent's name) to every audit log entry.",
        "30-60 min", "feat(logging): record whether a user or the AI acted",
        "Auditors and enterprise buyers ask who did what, and Art. 12 expects traceable records.",
    )),
    (("prompt-level restriction",), _Advice(
        "an instruction in the prompt is the only thing stopping the model from taking an action.",
        "Enforce the rule in code: check permissions and allowed arguments before the tool runs, whatever the model asked for.",
        "1-2 hours", "fix(security): enforce tool restrictions in code",
        "Injected text can override a prompt, so security reviews do not accept prompts as controls.",
    )),
    (("oauth scope",), _Advice(
        "an OAuth scope is requested that no code uses.",
        "Remove the scope from the request, or add the call that needs it.",
        "15 min", "fix(security): drop unused OAuth scopes",
        "Unused scopes widen what a stolen token can do.",
    )),
    (("long-lived credential",), _Advice(
        "a long-lived credential is used in code the model can drive.",
        "Use short-lived, narrowly scoped tokens in code the model drives, and keep the long-lived key out of that module.",
        "1-2 hours", "fix(security): use short-lived credentials near the model",
        "If the model is tricked into misusing it, a long-lived key stays useful to an attacker.",
    )),
    # ── Secrets and unsafe loading ──
    ((".env", ".gitignore"), _Advice(
        "`.env` is not ignored by git.",
        "Add `.env` to `.gitignore`. If it was ever committed, rotate the keys in it.",
        "15 min", "chore(security): keep .env out of git",
        "One `git add .` publishes your keys.",
    )),
    (("unsafe deserialization",), _Advice(
        "data is deserialized with a format that can run code.",
        "Use a data-only format (JSON, `yaml.safe_load`, `safetensors`) and never unpickle data you did not create.",
        "30-60 min", "fix(security): replace unsafe deserialization",
        "A crafted payload runs code in your service.",
    )),
    (("unsafe model loading",), _Advice(
        "model files are loaded with pickle, which runs code from the file.",
        "Load weights with `safetensors` or `torch.load(..., weights_only=True)`, and only from sources you control.",
        "30-60 min", "fix(security): load model files safely",
        "A tampered model file executes code when it is loaded (Art. 15 cybersecurity).",
    )),
    # ── Model output and tests ──
    (("no output validation",), _Advice(
        "model output is used without being checked.",
        "Validate model output before use: structured outputs or a schema, plus a content check where users see it.",
        "1-2 hours", "feat(ai-safety): validate model output",
        "Enterprise reviews ask how you stop malformed or harmful model output from reaching users or downstream code.",
    )),
    (("adversarial test step",), _Advice(
        "CI does not run adversarial tests.",
        "Run your prompt-injection and abuse-case tests as a CI step, so a regression blocks the merge.",
        "30-60 min", "ci(ai-safety): run adversarial tests in CI",
    )),
    # ── Dependencies, models and prompts ──
    (("unpinned ai dependencies",), _Advice(
        "AI framework packages have no version constraint.",
        "Pin the AI packages in `requirements.txt` or `pyproject.toml` (`package==1.2.3`), or commit a lockfile.",
        "15 min", "chore(supply-chain): pin AI framework versions",
    )),
    (("deprecated api",), _Advice(
        "code calls an API that its framework has deprecated.",
        "Move to the current API named in the framework's migration guide before the old one is removed.",
        "1-2 hours", "refactor: replace deprecated AI framework API",
    )),
    (("floating alias",), _Advice(
        "the model is referenced by an alias that moves to new versions.",
        "Use a dated model snapshot (for example `gpt-4o-2024-08-06`) and change it deliberately.",
        "15 min", "chore(model): pin the model to a dated snapshot",
        "Behaviour can change without a deploy, and buyers ask which model version served a request.",
    )),
    (("system prompt is an inline",), _Advice(
        "the system prompt lives as a string in code, with no version of its own.",
        "Move the prompt to its own versioned file and log its version or hash with each call.",
        "30-60 min", "refactor(prompts): version the system prompt",
        "Without a version you cannot say which prompt produced a given output.",
    )),
    (("tools defined inline",), _Advice(
        "tool definitions are written inline, with no versioned manifest.",
        "Keep tool definitions in one versioned file and log its version with each call.",
        "30-60 min", "refactor(agent): version tool definitions",
        "Without a version you cannot say which tools the agent had when it acted.",
    )),
    (("without baseline comparison",), _Advice(
        "agent behaviour is recorded but never compared with a baseline.",
        "Save a baseline of normal behaviour (tools used, steps, refusal rate) and alert when a run departs from it.",
        "Half day", "feat(monitoring): compare agent behaviour with a baseline",
        "Drift goes unnoticed until a customer reports it.",
    )),
    (("bare print()",), _Advice(
        "source files write to the console with `print()` instead of a logger.",
        "Replace `print()` with a logger, so messages carry a level and a timestamp and reach your log store.",
        "30-60 min", "refactor(logging): replace print() with a logger",
    )),
    # ── Cloud, Kubernetes, Docker and CI ──
    (("cloudtrail not",), _Advice(
        "AI resources are deployed with no CloudTrail trail.",
        "Declare a CloudTrail trail that covers the account and delivers to a protected bucket.",
        "30-60 min", "feat(infra): enable CloudTrail",
        "Without it there is no record of who changed or called the AI infrastructure (Art. 12, SOC 2 CC7.2).",
    )),
    (("no kms",), _Advice(
        "AI resources use no customer-managed encryption key.",
        "Create a KMS key and use it for the buckets, volumes and endpoints that hold model data.",
        "30-60 min", "feat(infra): encrypt AI resources with a KMS key",
        "Enterprise buyers ask who controls the keys that protect their data.",
    )),
    (("risk-tier tag missing",), _Advice(
        "AI resources carry no `ai-act-risk-tier` tag.",
        "Tag each AI resource with `ai-act-risk-tier` (minimal, limited or high).",
        "15 min", "chore(infra): tag AI resources with their risk tier",
        "An inventory of AI systems by risk tier is the first thing an auditor asks for.",
    )),
    (("region is not eu",), _Advice(
        "the AI workload is deployed outside the EU.",
        "Deploy to an EU region, or document the transfer safeguards (standard contractual clauses or an adequacy decision) for the region you use.",
        "Half day", "docs(infra): move to an EU region or document the transfer",
        "EU customers ask where data is processed, and transfers need GDPR Chapter V safeguards.",
    )),
    (("runasnonroot",), _Advice(
        "a container may run as root.",
        "Set `securityContext.runAsNonRoot: true` and a non-zero `runAsUser` on the workload.",
        "15 min", "fix(k8s): run containers as non-root",
        "A compromised container that runs as root is much easier to break out of.",
    )),
    (("liveness/readiness",), _Advice(
        "a workload has no liveness or readiness probe.",
        "Add a `livenessProbe` and a `readinessProbe` to the container.",
        "30 min", "fix(k8s): add liveness and readiness probes",
        "Kubernetes cannot restart a hung model server or hold traffic back while it loads.",
    )),
    (("no networkpolicy",), _Advice(
        "no NetworkPolicy limits traffic between pods.",
        "Add a default-deny NetworkPolicy for the namespace, then allow only the connections each workload needs.",
        "1-2 hours", "feat(k8s): add NetworkPolicies",
        "Any compromised pod can reach every other pod, including the model server.",
    )),
    (("no explicit permissions",), _Advice(
        "a GitHub Actions workflow does not declare `permissions:`.",
        "Add a top-level `permissions:` block with the least the workflow needs (often `contents: read`).",
        "15 min", "ci(security): set least-privilege workflow permissions",
        "The job token then gets the repository's default access, which is often write.",
    )),
    (("missing user directive",), _Advice(
        "the image runs as root because its Dockerfile has no `USER`.",
        "Create a non-root user in the Dockerfile and switch to it with `USER` before the entry point.",
        "15 min", "fix(docker): run the image as a non-root user",
        "A compromised container that runs as root is much easier to break out of.",
    )),
    (("base image",), _Advice(
        "the Docker base image is not pinned.",
        "Pin the base image to a digest (`FROM image@sha256:...`), or at least to an exact version tag.",
        "15 min", "chore(supply-chain): pin the Docker base image",
    )),
    # ── Documentation and oversight (2027 roadmap) ──
    (("no readme",), _Advice(
        "the repository has no README.",
        "Add a README that says what the system does, who it is for and its known limits.",
        "30 min", "docs: add a README",
    )),
    (("docstring coverage",), _Advice(
        "many public functions have no docstring.",
        "Document the public functions on the AI code paths first: what goes in, what comes out and the limits.",
        "Half day", "docs: document public AI functions",
    )),
    (("readme quality",), _Advice(
        "the README says little about intended use and limits.",
        "Extend the README with the intended use, the known limits and how to report a problem.",
        "30-60 min", "docs: describe intended use and limits in the README",
    )),
    (("no human oversight",), _Advice(
        "nothing in the code lets a person review, override or stop the AI.",
        "Add a way for a person to review or override the AI's decisions and to switch it off, and record when they do.",
        "Half day", "feat(oversight): add human review and override",
    )),
    (("declared operator role",), _Advice(
        "the role you declared does not match what the code does.",
        "Check which role applies. Pass the right one with `--role`, or keep yours if you know the code signal is misleading.",
        "15 min", "docs(ai-act): confirm the operator role",
    )),
)


def _specific_advice(name_lower: str) -> _Advice | None:
    for keys, advice in _SPECIFIC_ADVICE:
        if all(key in name_lower for key in keys):
            return advice
    return None


def _describe_component(
    comp: DiscoveredComponent,
    bucket: Literal["ship_now", "enterprise_deals", "later_2027"],
    high_risk_verticals: list[str],
) -> tuple[str, str, str, str, str]:
    """Return (what_is_wrong, why_it_matters_now, effort_estimate, suggested_pr_title, fix_hint).

    Advice written for this gap wins; the area-level text is the fallback and
    supplies the reason when the specific row has none of its own.
    """
    what, why, effort, pr_title, fix = _describe_by_category(comp, bucket, high_risk_verticals)
    name_clean = _clean_text(comp.name)
    # A finding from an ingested report keeps its own tool's wording and fix.
    external = comp.component_type in {"claude_security_plugin", "external_security_sarif"}
    advice = None if external else _specific_advice(name_clean.lower())
    if advice is None:
        return what, why, effort, pr_title, fix
    loc = f" in `{comp.file_path}`" if comp.file_path else ""
    return (f"{name_clean}{loc}: {advice.problem}", advice.why or why, advice.effort, advice.pr_title, advice.fix)


def _describe_by_category(
    comp: DiscoveredComponent,
    bucket: Literal["ship_now", "enterprise_deals", "later_2027"],
    high_risk_verticals: list[str],
) -> tuple[str, str, str, str, str]:
    """Return (what_is_wrong, why_it_matters_now, effort_estimate, suggested_pr_title, fix_hint)."""
    name_clean = _clean_text(comp.name)
    name_lower = name_clean.lower()
    comp_type = comp.component_type.lower()
    dims = set(comp.compliance_dimensions)
    loc = f" in `{comp.file_path}`" if comp.file_path else ""

    if bucket == "ship_now":
        if comp_type == "article_50_transparency" or dims & {"transparency", "content_transparency"}:
            return (
                f"{name_clean}{loc}: users or generated outputs lack required AI disclosure or content marking.",
                "EU AI Act Art. 50 transparency obligations have been live since 2 Aug 2026 — applies today to customer-facing AI and synthetic content.",
                "30 min",
                "feat(transparency): add Art. 50 AI disclosure and content marking",
                "Add a clear UI/API notice ('You are interacting with an AI assistant') and machine-readable C2PA / watermark metadata for generated media.",
            )
        if comp_type == "mcp_toolchain" or "mcp" in name_lower:
            return (
                f"{name_clean}{loc}: MCP server configuration exposes your agent to tool poisoning, credential theft, or unauthorized remote calls.",
                "Live exploit risk today — a single compromised MCP tool or leaked `.mcp.json` secret can exfiltrate customer data or hijack sessions.",
                "30-60 min",
                "fix(security): harden MCP server config and remove exposed secrets",
                "Move credentials to environment variables, require auth/localhost binding on MCP endpoints, pin package versions, and audit tool descriptions.",
            )
        if comp_type == "claude_code_security" or any(
            k in name_lower for k in ("bypasspermissions", "bash(*)", "unsafe hook", ".claude/settings")
        ):
            return (
                f"{name_clean}{loc}: Claude Code settings grant unrestricted shell/tool permissions or run unreviewed hooks.",
                "Over-privileged AI coding settings can run arbitrary shell commands or leak secrets during everyday development.",
                "15 min",
                "chore(security): tighten .claude/settings.json to least privilege",
                "Remove `bypassPermissions` and `Bash(*)`; allowlist only the specific test/lint commands your repo needs.",
            )
        if comp_type == "lethal_trifecta" or "lethal trifecta" in name_lower:
            return (
                f"{name_clean}{loc}: your agent combines private data access, untrusted external input, and outbound action tools without an isolation boundary.",
                "This is the #1 real-world agentic exploit chain (indirect prompt injection -> silent data exfiltration).",
                "1-2 hours",
                "fix(agent): add human approval gate and isolate untrusted tool input",
                "Break the trifecta: require explicit human approval before outbound writes/sends, or strip untrusted content from privileged tool contexts.",
            )
        if any(k in name_lower for k in ("secret", "credential", "api key", "api_key", "password", "token", "private key")):
            return (
                f"{name_clean}{loc}: a secret or credential appears hardcoded in source or config.",
                "Immediate breach risk — leaked keys are scraped within minutes and fail every customer security check.",
                "15 min",
                "fix(security): remove hardcoded secret and load from environment",
                "Rotate the exposed key immediately, load it via environment variables/secrets manager, and install `hooks/sensitive-data-guard.json`.",
            )
        if comp_type == "agent_cascade" or any(k in name_lower for k in ("unbounded", "loop", "cascade")):
            return (
                f"{name_clean}{loc}: an agent or subagent loop lacks a hard iteration/token budget cap.",
                "Runaway agent loops cause sudden API bill spikes, DoS outages, and cascading bad actions in production.",
                "30 min",
                "fix(agent): enforce max_iterations and cost budget on agent loops",
                "Add an explicit `max_iterations` / `max_steps` ceiling, timeout, and circuit-breaker stop condition on every agent loop.",
            )
        return (
            f"{name_clean}{loc}: high-severity runtime security gap in an AI code path.",
            "Exploitable in production today and mapped to EU AI Act Art. 15(4) cybersecurity resilience.",
            "1-2 hours",
            f"fix(security): resolve {_slug(name_clean, max_len=36)}",
            "Open the file at the place shown and close the gap the title names, then scan again to confirm it is gone. `/ai-act-scan` shows the evidence behind it.",
        )

    if bucket == "enterprise_deals":
        if "timeout" in name_lower and ("http" in name_lower or "request" in name_lower):
            return (
                f"{name_clean}{loc}: outbound HTTP requests lack an explicit `timeout=` parameter.",
                "Hung upstream API calls exhaust worker threads and cause cascading production outages (Art. 15 resilience).",
                "15 min",
                "fix(resilience): add explicit timeout= to outbound HTTP calls",
                "Pass an explicit `timeout=` (e.g. `timeout=10`) on every outbound `requests`/`httpx` HTTP call.",
            )
        if "substantial" in name_lower and "modification" in name_lower:
            return (
                f"{name_clean}{loc}: no documented procedure for detecting substantial modifications (Art. 3(23) / Art. 25).",
                "Enterprise buyers ask how you control fine-tunes, model swaps, and intended-purpose changes before release.",
                "30 min",
                "docs(governance): document Art. 25 substantial-modification change-control procedure",
                "Document a change-control checklist (fine-tuning, model swap, or purpose change triggers Art. 25 re-assessment).",
            )
        if "prompt injection" in name_lower:
            return (
                f"{name_clean}{loc}: LLM prompts lack explicit input/output guardrails against prompt injection.",
                "Enterprise security teams test for prompt injection resilience and system/user prompt separation before onboarding.",
                "1-2 hours",
                "fix(ai-safety): add prompt injection guards and prompt boundaries",
                "Add system/user prompt boundaries and input/output guardrails around untrusted user text passed to LLMs.",
            )
        if "rate limit" in name_lower:
            return (
                f"{name_clean}{loc}: AI endpoints lack explicit rate limiting or quota controls.",
                "Unthrottled LLM endpoints expose startups to sudden API bill spikes and denial-of-service abuse (Art. 15).",
                "30-60 min",
                "feat(security): add rate limiting and token budgets on AI endpoints",
                "Add per-user/IP rate limiting and token budgets on AI endpoints to prevent abuse and DoS (Art. 15).",
            )
        if "input validation" in name_lower:
            return (
                f"{name_clean}{loc}: external request payloads are not validated with strict schemas before hitting models or tools.",
                "Strict input validation prevents injection, malformed tool arguments, and unexpected runtime failures.",
                "30-60 min",
                "feat(security): validate external AI inputs with strict schemas",
                "Validate all external request payloads with strict schemas (e.g., Pydantic/Zod) before passing to models or tools.",
            )
        if comp_type == "claude_code_security" or "security review" in name_lower:
            return (
                f"{name_clean}{loc}: no automated PR security review workflow is configured for AI/agent code changes.",
                "Enterprise security questionnaires routinely ask for documented automated security review on every pull request.",
                "30 min",
                "ci(security): add PR security review workflow",
                "Wire `/ai-act-security-review` or `anthropics/claude-code-security-review` into pull requests using `templates/security-scan-instructions.md`.",
            )
        if any(k in name_lower for k in ("unpinned", "floating", "latest", "npx -y", "uvx", "dockerfile", "supply chain")) or comp_type == "cicd_dockerfile":
            return (
                f"{name_clean}{loc}: dependencies, MCP servers, base images, or CI actions are unpinned.",
                "Unpinned supply chains fail SOC 2 CC8.1 change-management checks and expose builds to upstream hijacking.",
                "30 min",
                "chore(supply-chain): pin MCP servers, Docker base images, and CI actions",
                "Pin exact versions or SHA digests in `.mcp.json`, `Dockerfile`, lockfiles, and GitHub Actions workflows.",
            )
        if comp_type == "logging_monitoring" or "logging" in dims or "log" in name_lower:
            return (
                f"{name_clean}{loc}: AI inference calls lack structured audit logging with correlation IDs.",
                "Unblocks enterprise auditability questionnaires (SOC 2 CC7.2, ISO 27002 8.15) and EU AI Act Art. 12 record-keeping.",
                "1-2 hours",
                "feat(logging): add structured audit logging with request correlation IDs",
                "Emit structured JSON logs (`structlog` or stdlib logger) with request/session ID, model version, and timestamp on every AI call.",
            )
        if comp_type in {"fairness_testing", "adversarial_robustness", "test_suite"}:
            return (
                f"{name_clean}{loc}: automated robustness, prompt-injection, or bias regression tests are missing.",
                "Enterprise buyers ask for pre-release AI safety/evaluation test evidence before signing annual contracts.",
                "Half day",
                "test(ai-safety): add prompt-injection and evaluation regression suite",
                "Add a `tests/` suite covering prompt-injection refusal, schema validation, and domain accuracy/bias checks in CI.",
            )
        return (
            f"{name_clean}{loc}: a hardening gap that enterprise security reviews ask about.",
            "Enterprise buyers check least-privilege auth, tenant isolation, and cloud hardening during SOC 2 / GDPR security reviews.",
            "1-2 hours",
            f"fix(hardening): tighten {_slug(name_clean, max_len=36)}",
            "Open the file at the place shown and close the gap the title names, then scan again to confirm it is gone. `/ai-act-scan` shows the evidence behind it.",
        )

    # Bucket 3: later_2027
    vertical_note = (
        f" Detected potential Annex III high-risk signals ({', '.join(high_risk_verticals[:2])}) — plan ahead."
        if high_risk_verticals
        else " Unless your product enters an Annex III high-risk vertical, keep this lightweight until closer to the deadline."
    )
    if "dataset versioning" in name_lower or "versioning" in name_lower and "data_gov" in dims:
        return (
            f"{name_clean}{loc}: data pipeline lacks dataset versioning or lineage tracking (Art. 10(2)).",
            f"Digital Omnibus (Reg. 2026/1744) deferred Annex III Art. 10 duties to 2 Dec 2027.{vertical_note}",
            "1-2 hours",
            "chore(data): add dataset versioning and lineage manifest",
            "Pin dataset versions and checksums (e.g., DVC, LakeFS, or SHA-256 manifest) for Art. 10(2) lineage.",
        )
    if "data quality" in name_lower or ("quality" in name_lower and "data_gov" in dims):
        return (
            f"{name_clean}{loc}: data pipeline lacks automated data quality / schema checks (Art. 10(3)).",
            f"Digital Omnibus (Reg. 2026/1744) deferred Annex III Art. 10 duties to 2 Dec 2027.{vertical_note}",
            "1-2 hours",
            "feat(data): add automated dataset schema and quality validation",
            "Add automated schema/null/drift validation (e.g., Great Expectations, Pandera, or Pydantic) before training/inference.",
        )
    return (
        f"{name_clean}{loc}: governance or compliance documentation gap.",
        (
            "Digital Omnibus (Reg. 2026/1744) deferred Annex III high-risk obligations (Art. 9-15, 17, 26, 27) "
            f"to 2 Dec 2027 (and Annex I safety-component products to 2 Aug 2028).{vertical_note}"
        ),
        "Half day",
        f"docs(ai-act): add {_slug(name_clean, max_len=36)} documentation",
        "Keep a lightweight living doc (`MODEL_CARD.md`, `DATA_CARD.md`, or risk register) and refresh it quarterly as your product matures.",
    )


def _extract_top_levers(
    result: ScanResult,
    cross_framework: dict[str, Any] | CrossFrameworkScanProjection | None,
) -> list[QuickWinLever]:
    """Build up to 3 'Satisfy Once, Comply Everywhere' founder levers."""
    raw_levers: list[dict[str, Any]] = []

    if isinstance(cross_framework, CrossFrameworkScanProjection):
        raw_levers = [lever.model_dump() for lever in cross_framework.satisfy_once_levers]
    elif isinstance(cross_framework, dict):
        maybe = cross_framework.get("satisfy_once_levers")
        if isinstance(maybe, list):
            raw_levers = [item for item in maybe if isinstance(item, dict)]
    elif result.compliance_scores:
        proj = project_scan_to_frameworks(result)
        raw_levers = [lever.model_dump() for lever in proj.satisfy_once_levers]

    levers: list[QuickWinLever] = []
    for item in raw_levers[:3]:
        dim_id = str(item.get("dimension_id", ""))
        label = str(item.get("dimension_label") or (DIMENSIONS[dim_id].label if dim_id in DIMENSIONS else dim_id))
        fws_raw = item.get("frameworks_helped") or []
        fw_labels = [FRAMEWORK_LABELS.get(str(fw), str(fw)) for fw in fws_raw]
        controls_closed = int(item.get("controls_closed_count", 0) or 0)
        summary = _clean_text(str(item.get("impact_summary", "")))
        if not summary:
            summary = (
                f"One engineering fix supports {controls_closed} controls across "
                f"{len(fw_labels)} frameworks at once."
            )
        levers.append(
            QuickWinLever(
                control=label,
                frameworks_unlocked=fw_labels,
                why_it_matters=summary,
            )
        )
    return levers


def _synthesize_dimension_items(
    result: ScanResult,
    ship_now: list[TriageItem],
    enterprise_deals: list[TriageItem],
    later_2027: list[TriageItem],
    high_risk_verticals: list[str],
    *,
    out_of_scope: set[str] | None = None,
) -> None:
    """Back-fill critical missing dimensions from compliance_scores when no explicit gap component exists.

    Dimensions owed only by other operator roles (``out_of_scope``) are never
    back-filled, except the role-agnostic security / transparency areas.
    """
    covered_dims: set[str] = {
        d for d in (out_of_scope or set()) if d not in _ROLE_AGNOSTIC_DIMENSIONS
    }
    for bucket_items in (ship_now, enterprise_deals, later_2027):
        for item in bucket_items:
            covered_dims.update(item.dimensions)

    # Art. 50 live transparency check
    for dim_id in ("transparency", "content_transparency"):
        score = result.compliance_scores.get(dim_id)
        if score is not None and score < 30.0 and dim_id not in covered_dims:
            dim = DIMENSIONS.get(dim_id)
            ship_now.append(
                TriageItem(
                    id=f"ship-now-dim-{dim_id}",
                    title=f"Missing {dim.label if dim else dim_id} disclosure (Art. 50)",
                    bucket="ship_now",
                    what_is_wrong=(
                        f"Low evidence ({score:.0f}%) for {dim.label if dim else dim_id}: no clear user-facing AI disclosure "
                        "or synthetic-content marking was detected."
                    ),
                    why_it_matters_now=(
                        "EU AI Act Art. 50 transparency obligations have been live since 2 Aug 2026 — "
                        "shipping a visible disclosure banner or metadata tag takes minutes."
                    ),
                    effort_estimate="30 min",
                    suggested_pr_title="feat(transparency): add Art. 50 AI interaction disclosure",
                    articles=[dim.article] if dim else ["Art. 50"],
                    dimensions=[dim_id],
                    fix_hint="Add a concise 'Powered by AI' notice in your UI/API response and mark synthetic media with C2PA/watermark metadata.",
                )
            )
            covered_dims.add(dim_id)
            break  # One combined Art. 50 prompt is enough if both are low

    # Enterprise deal blockers from low scores
    enterprise_candidates = (
        ("logging", "Add structured AI audit logging", "feat(logging): add structured audit logs for AI calls", "1-2 hours"),
        ("security", "Strengthen AI endpoint security controls", "fix(security): add input validation and auth guards on AI routes", "1-2 hours"),
        ("access_control", "Enforce RBAC / auth on AI endpoints", "fix(auth): enforce role-based access control on AI endpoints", "1-2 hours"),
    )
    for dim_id, title, pr_title, effort in enterprise_candidates:
        score = result.compliance_scores.get(dim_id)
        if score is not None and score < 30.0 and dim_id not in covered_dims:
            dim = DIMENSIONS.get(dim_id)
            enterprise_deals.append(
                TriageItem(
                    id=f"enterprise-dim-{dim_id}",
                    title=title,
                    bucket="enterprise_deals",
                    what_is_wrong=f"Low evidence ({score:.0f}%) for {dim.label if dim else dim_id}.",
                    why_it_matters_now=(
                        "Shows up on nearly every enterprise security questionnaire, SOC 2 Type II audit, and GDPR review."
                    ),
                    effort_estimate=effort,
                    suggested_pr_title=pr_title,
                    articles=[dim.article] if dim else ["Art. 15"],
                    dimensions=[dim_id],
                    fix_hint="Implement minimal production-grade logging, auth middleware, and input validation around AI calls.",
                )
            )
            covered_dims.add(dim_id)

    # Roadmap 2027 items from low governance/doc scores (cap at 3 if none present)
    if not later_2027:
        roadmap_dims = (
            "risk_mgmt",
            "tech_docs",
            "human_oversight",
            "data_gov",
            "quality_management",
            "deployer_obligations",
        )
        added = 0
        vertical_note = (
            f" High-risk vertical signals detected ({', '.join(high_risk_verticals[:2])})."
            if high_risk_verticals
            else " Track on roadmap unless you enter an Annex III high-risk vertical."
        )
        for dim_id in roadmap_dims:
            score = result.compliance_scores.get(dim_id)
            if score is not None and score < 30.0 and dim_id not in covered_dims:
                dim = DIMENSIONS.get(dim_id)
                label = dim.label if dim else dim_id
                later_2027.append(
                    TriageItem(
                        id=f"later-2027-dim-{dim_id}",
                        title=f"Document {label} ({dim.article if dim else 'EU AI Act'})",
                        bucket="later_2027",
                        what_is_wrong=f"No code-observable evidence ({score:.0f}%) for {label}.",
                        why_it_matters_now=(
                            "Digital Omnibus (Reg. 2026/1744) deferred Annex III high-risk obligations to "
                            f"2 Dec 2027 (and Annex I products to 2 Aug 2028).{vertical_note}"
                        ),
                        effort_estimate="Half day",
                        suggested_pr_title=f"docs(ai-act): add {dim_id} starter documentation",
                        articles=[dim.article] if dim else [],
                        dimensions=[dim_id],
                        fix_hint="Start with a lightweight markdown template (`MODEL_CARD.md`, `DATA_CARD.md`, or risk register) and expand before 2 Dec 2027.",
                    )
                )
                covered_dims.add(dim_id)
                added += 1
                if added >= 3:
                    break


def format_founder_brief(triage: FounderTriage) -> str:
    """Render a crisp, <50-line jargon-free Markdown brief for founders.

    Safe to paste directly into a customer security questionnaire, investor
    memo, or GitHub/Linear issue. Contains zero remote URLs.
    """
    if not triage.is_ai_system:
        out_of_scope = [
            "# Founder AI Compliance Brief",
            "",
            f"**Status:** {triage.headline}",
            "",
            triage.role_plain_english,
            "",
            (
                "_No conclusion can be drawn from this scan. Re-run it, and report the failure with "
                "`/ai-act-feedback` if it repeats._"
                if triage.analyzer_errors
                else "_No EU AI Act action items apply until AI/ML or agent components are added._"
            ),
        ]
        return "\n".join(out_of_scope)

    counts = triage.summary_counts
    lines: list[str] = [
        "# Founder AI Compliance Brief",
        "",
        f"**Headline:** {triage.headline}",
        f"**Your Role (`{triage.operator_role}`):** {triage.role_plain_english}",
        (
            f"**Action Summary:** {counts.get('ship_now', len(triage.ship_now))} fix before shipping | "
            f"{counts.get('enterprise_deals', len(triage.enterprise_deals))} enterprise deal blockers | "
            f"{counts.get('later_2027', len(triage.later_2027))} roadmap (2 Dec 2027)"
        ),
    ]

    def _append_bucket(heading: str, items: list[TriageItem], limit: int) -> None:
        lines.append("")
        lines.append(f"## {heading}")
        if not items:
            lines.append("- None detected.")
            return
        for item in items[:limit]:
            fp = (item.file_path or "").strip()
            loc = f" (`{fp}`)" if fp and fp.lower() not in {"(no file)", "project", "n/a"} else ""
            lines.append(f"- **{item.title}**{loc} — _{item.effort_estimate}_. {item.fix_hint or item.what_is_wrong}")
        if len(items) > limit:
            lines.append(f"- _+{len(items) - limit} additional item(s) in full JSON triage._")

    _append_bucket("1. Fix Before Shipping (Live Today)", triage.ship_now, 3)
    _append_bucket("2. Unblock Enterprise Deals (SOC 2 / GDPR / OWASP)", triage.enterprise_deals, 3)
    _append_bucket("3. Roadmap (2 Dec 2027 — Digital Omnibus)", triage.later_2027, 2)

    if triage.top_cross_framework_levers:
        lines.append("")
        lines.append("## Satisfy Once, Comply Everywhere")
        for lever in triage.top_cross_framework_levers[:3]:
            fws = ", ".join(lever.frameworks_unlocked[:4])
            lines.append(f"- **{lever.control}** -> supports {fws}")

    if triage.vendor_contract_checklist:
        lines.append("")
        lines.append("## Vendor Contract Checklist (Deployer)")
        for item in triage.vendor_contract_checklist[:3]:
            lines.append(f"- {item}")

    if triage.not_for_your_role:
        lines.append("")
        lines.append(
            f"_{len(triage.not_for_your_role)} item(s) apply only to AI providers or other roles, "
            f"not to a {triage.operator_role}, so they are left out (for example "
            f"\"{triage.not_for_your_role[0]}\"). If you train, fine-tune or rebrand the model, "
            "re-run with `--role provider`._"
        )

    if triage.suppressed:
        lines.append("")
        lines.append(
            f"_{len(triage.suppressed)} item(s) were marked not applicable in `.antifragile-harness.toml` "
            f"and left out, for example \"{triage.suppressed[0]}\"._"
        )
    if triage.suppression_problems:
        lines.append("")
        more = f" (+{len(triage.suppression_problems) - 1} more)" if len(triage.suppression_problems) > 1 else ""
        lines.append(f"_Suppression ignored: {triage.suppression_problems[0]}{more}_")
    if triage.pending_scaffolds:
        lines.append("")
        more = f" (+{len(triage.pending_scaffolds) - 1} more)" if len(triage.pending_scaffolds) > 1 else ""
        lines.append(
            f"_{len(triage.pending_scaffolds)} starter file(s) from a fix run are not finished and do not "
            f"count as evidence yet: `{triage.pending_scaffolds[0]}`{more}. Wire each one in, then delete "
            "its `antifragile-harness:scaffold` line._"
        )
    if triage.analyzer_errors:
        lines.append("")
        lines.append(
            f"_Scan incomplete: the check(s) {', '.join(triage.analyzer_errors)} failed, so items may be "
            "missing. Re-run, and report it with `/ai-act-feedback` if it repeats._"
        )

    lines.append("")
    lines.append(
        "_This scan reads code and configuration only. Policies, contracts, training and "
        "how the system is used in practice are not verified._"
    )
    lines.append("")
    lines.append(
        "_Key dates (Reg. 2024/1689 & Digital Omnibus Reg. 2026/1744): "
        "Art. 50 transparency live 2 Aug 2026 | EN 18286:2026 QMS Oct 2026 | "
        "Annex III high-risk 2 Dec 2027 | Annex I products 2 Aug 2028._"
    )

    # Guarantee strictly < 50 lines
    if len(lines) >= 50:
        lines = lines[:48] + ["_Truncated to stay concise; inspect JSON triage for full list._"]

    return "\n".join(lines)


def build_founder_triage(
    result: ScanResult,
    cross_framework: dict[str, Any] | CrossFrameworkScanProjection | None = None,
) -> FounderTriage:
    """Build a deterministic, founder-friendly 3-bucket compliance triage from a ``ScanResult``."""
    if not result.is_ai_system:
        scope_unknown = bool(result.analyzer_errors) and "could not be determined" in result.scope_note
        triage = FounderTriage(
            is_ai_system=False,
            headline=(
                "Scan incomplete — whether the EU AI Act applies to this repository could not be determined."
                if scope_unknown
                else "No AI/ML system detected — EU AI Act obligations do not appear to apply to this repository."
            ),
            operator_role="out_of_scope",
            role_plain_english=(
                result.scope_note
                if scope_unknown
                else "No AI/ML framework, model, or agent runtime was detected, so EU AI Act "
                "obligations under Art. 3(1) do not appear to apply to this repository."
            ),
            analyzer_errors=list(result.analyzer_errors) if scope_unknown else [],
            ship_now=[],
            enterprise_deals=[],
            later_2027=[],
            top_cross_framework_levers=[],
            vendor_contract_checklist=[],
            summary_counts={
                "ship_now": 0,
                "enterprise_deals": 0,
                "later_2027": 0,
                "total_gaps": 0,
            },
        )
        triage.brief_markdown = format_founder_brief(triage)
        return triage

    operator_role = result.active_role or (result.inferred_roles[0] if result.inferred_roles else "deployer")
    role_plain = _ROLE_PLAIN_ENGLISH.get(operator_role, _ROLE_PLAIN_ENGLISH["deployer"])
    high_risk_verticals = _detect_high_risk_verticals(result)

    ship_now: list[TriageItem] = []
    enterprise_deals: list[TriageItem] = []
    later_2027: list[TriageItem] = []
    not_for_your_role: list[str] = []
    out_of_scope = set((result.role_scope or {}).get("out_of_scope_dimensions", []))

    gap_components = [c for c in result.components if c.compliance_impact == "gap"]
    for idx, comp in enumerate(gap_components, start=1):
        if _owed_only_by_other_roles(list(comp.compliance_dimensions), out_of_scope):
            title = _clean_text(comp.name)
            if title not in not_for_your_role:
                not_for_your_role.append(title)
            continue
        bucket = _classify_component_bucket(comp)
        what_wrong, why_now, effort, pr_title, fix_hint = _describe_component(
            comp, bucket, high_risk_verticals
        )
        tool_fix = _external_tool_fix(comp)
        if tool_fix:
            # The security tool's own recommendation ("Use parameterized
            # queries") beats a generic keyword-chosen hint.
            fix_hint = tool_fix
        item = TriageItem(
            id=f"{bucket.replace('_', '-')}-{_slug(comp.component_type, max_len=20)}-{idx}",
            title=_clean_text(comp.name),
            bucket=bucket,
            what_is_wrong=what_wrong,
            why_it_matters_now=why_now,
            effort_estimate=effort,
            suggested_pr_title=pr_title,
            file_path=_clean_text(comp.file_path),
            line_number=_extract_line_number(comp),
            articles=_articles_for_component(comp),
            dimensions=list(comp.compliance_dimensions),
            fix_hint=fix_hint,
        )
        if bucket == "ship_now":
            ship_now.append(item)
        elif bucket == "enterprise_deals":
            enterprise_deals.append(item)
        else:
            later_2027.append(item)

    _synthesize_dimension_items(
        result, ship_now, enterprise_deals, later_2027, high_risk_verticals, out_of_scope=out_of_scope,
    )
    suppressed = _apply_suppressions(result, (ship_now, enterprise_deals, later_2027))

    top_levers = _extract_top_levers(result, cross_framework)
    vendor_checklist = list(_DEPLOYER_VENDOR_CONTRACT_CHECKLIST) if operator_role == "deployer" else []

    summary_counts = {
        "ship_now": len(ship_now),
        "enterprise_deals": len(enterprise_deals),
        "later_2027": len(later_2027),
        "total_gaps": len(ship_now) + len(enterprise_deals) + len(later_2027),
        "not_for_your_role": len(not_for_your_role),
        "suppressed": len(suppressed),
    }

    if ship_now:
        headline = (
            f"{result.project_name}: fix {len(ship_now)} ship-blocker(s) first "
            f"(live Art. 50 / security risks), then {len(enterprise_deals)} enterprise deal item(s)."
        )
    elif enterprise_deals:
        headline = (
            f"{result.project_name}: no immediate ship-blockers — tackle {len(enterprise_deals)} "
            "enterprise security/compliance item(s) to speed up customer deals."
        )
    elif later_2027:
        headline = (
            f"{result.project_name}: ready to ship today — track {len(later_2027)} roadmap item(s) "
            "ahead of the 2 Dec 2027 Digital Omnibus deadline."
        )
    else:
        headline = (
            f"{result.project_name}: clean baseline ({result.overall_compliance_pct:.1f}% evidence score) — "
            "no open compliance or security gaps detected."
        )

    triage = FounderTriage(
        is_ai_system=True,
        headline=headline,
        operator_role=operator_role,
        role_plain_english=role_plain,
        ship_now=ship_now,
        enterprise_deals=enterprise_deals,
        later_2027=later_2027,
        top_cross_framework_levers=top_levers,
        vendor_contract_checklist=vendor_checklist,
        not_for_your_role=not_for_your_role,
        suppressed=suppressed,
        suppression_problems=list(result.suppression_problems),
        pending_scaffolds=list(result.pending_scaffolds),
        analyzer_errors=list(result.analyzer_errors),
        summary_counts=summary_counts,
    )
    triage.brief_markdown = format_founder_brief(triage)
    return triage


def _apply_suppressions(result: ScanResult, buckets: tuple[list[TriageItem], ...]) -> list[str]:
    """Drop items the team marked not applicable; return ``"title: reason"`` notes.

    The engine already removed suppressed gaps from the scan; this also covers
    the area-level items built from low scores, which no single finding backs.
    """
    notes: list[str] = []

    def note(title: str, reason: str) -> None:
        line = f"{_clean_text(title)}: {_clean_text(reason)}"
        if line not in notes:
            notes.append(line)

    for finding in result.suppressed_findings:
        note(finding.title, finding.reason)
    if result.suppression_rules:
        for items in buckets:
            kept: list[TriageItem] = []
            for item in items:
                rule = first_match(
                    result.suppression_rules,
                    title=item.title,
                    file_path=item.file_path,
                    dimensions=item.dimensions,
                )
                if rule is None:
                    kept.append(item)
                else:
                    note(item.title, rule.reason)
            items[:] = kept
    return notes


__all__ = [
    "TriageItem",
    "QuickWinLever",
    "FounderTriage",
    "build_founder_triage",
    "format_founder_brief",
]
