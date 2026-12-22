"""GitHub Actions workflows that a stranger can turn against the repository.

Every rule here needs the same first ingredient: a trigger an outsider can fire
whose job holds the repository's own token (``issues``, ``issue_comment``,
``pull_request_target`` and the like). ``pull_request`` from a fork gets a
read-only token and no secrets, so it is not one of them.

The second ingredient differs per rule: an agent with real power, the
outsider's code being run, or the outsider's words in a shell command. One
without the other is how the vendors' own examples look, and is not reported.

A job that checks who started it (``author_association``, a same-repository
test, a label) is taken at its word.

Facts checked against the sources in December 2026: GitHub's refusal to check
out a fork under ``pull_request_target`` (changelog, 18 June 2026), Claude Code
Action GHSA-3p87-cmgv-85j2 (16 December 2026), run-gemini-cli CVE-2026-12537,
Trivy CVE-2026-33634, and AIR Security on AI Hulud (10 December 2026).
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from typing import Any, NamedTuple

from scanner.agent_files import CodingAgentFiles, parse_config
from scanner.analyzers._agent_common import (
    AGENT_WITHOUT_APPROVALS_RE,
    as_dict,
    as_list,
    check_stopped,
    finding,
    label,
    line_of,
    listed,
)
from scanner.analyzers._base import Finding, is_non_product_path

KNOWN_BAD_AS_OF = "20 December 2026"

_WORKFLOW_RE = re.compile(r"(?:^|/)\.github/workflows/[^/]+\.ya?ml$", re.IGNORECASE)
_ACTION_FILE_RE = re.compile(r"(?:^|/)action\.ya?ml$", re.IGNORECASE)
_OUTSIDE_TRIGGERS = frozenset({
    "issues", "issue_comment", "pull_request_target", "pull_request_review", "pull_request_review_comment",
    "discussion", "discussion_comment", "workflow_run",
})
# The triggers GitHub's fork checkout refusal covers.
_GUARDED_TRIGGERS = frozenset({"pull_request_target", "workflow_run"})
_AUTHOR_CHECK_RE = re.compile(
    r"author_association|head\.repo\.full_name\s*==|==\s*github\.event\.pull_request\.head\.repo\.full_name|"
    r"head\.repo\.fork\b|github\.(?:actor|triggering_actor)\s*==|event\.label\.name|"
    r"getCollaboratorPermission|collaborators/[^\n]{0,200}permission|check-user-permission",
    re.IGNORECASE,
)


class Job(NamedTuple):
    name: str
    body: dict
    steps: list[dict]
    text: str
    triggers: frozenset[str]
    checked: bool

    @property
    def outside(self) -> bool:
        """An outsider can start it, with the repository's token in the job."""
        return bool(self.triggers & _OUTSIDE_TRIGGERS) and not self.checked


def _triggers(workflow: dict) -> frozenset[str]:
    # YAML 1.1 reads a bare `on` key as the boolean True.
    on = workflow.get("on", workflow.get(True))
    if isinstance(on, str):
        return frozenset({on})
    return frozenset(str(event) for event in on) if isinstance(on, (list, dict)) else frozenset()


_EVENT_IS_RE = re.compile(r"github\.event_name\s*==\s*'(\w+)'")


def _alternatives(condition: str) -> list[str]:
    """The parts of an ``if:`` joined by ``||`` outside parentheses."""
    parts: list[str] = []
    depth = start = index = 0
    while index < len(condition):
        if condition[index] == "(":
            depth += 1
        elif condition[index] == ")":
            depth = max(0, depth - 1)
        elif depth == 0 and condition.startswith("||", index):
            parts.append(condition[start:index])
            start = index = index + 2
            continue
        index += 1
    parts.append(condition[start:])
    return parts


def _guards(condition: str) -> bool:
    """Every way into the job checks who started it, or is an event outsiders cannot fire."""
    if not condition.strip():
        return False
    return all(
        _AUTHOR_CHECK_RE.search(part)
        or any(event not in _OUTSIDE_TRIGGERS for event in _EVENT_IS_RE.findall(part))
        for part in _alternatives(condition[:5000])
    )


def _dump(value: Any) -> str:
    def keyed(node: Any) -> Any:
        """YAML allows a date or a number as a key; JSON does not."""
        if isinstance(node, dict):
            return {key if isinstance(key, str) else str(key): keyed(child) for key, child in node.items()}
        return [keyed(child) for child in node] if isinstance(node, list) else node

    try:
        return json.dumps(keyed(value), default=str)[:200_000]
    except (ValueError, RecursionError):
        return ""


def _jobs(workflow: Any) -> Iterator[Job]:
    workflow = as_dict(workflow)
    jobs = {str(name): as_dict(body) for name, body in as_dict(workflow.get("jobs")).items()}
    triggers = _triggers(workflow)
    dumped: dict[str, str] = {}  # one job can be needed by thousands
    for name, body in jobs.items():
        needs = body.get("needs")
        before = list(dict.fromkeys([needs] if isinstance(needs, str) else [str(n) for n in as_list(needs)]))[:20]
        for needed in before:
            if needed not in dumped:
                dumped[needed] = "checked" if _AUTHOR_CHECK_RE.search(_dump(jobs.get(needed))) else ""
        steps = [step for step in as_list(body.get("steps")) if isinstance(step, dict)]
        yield Job(
            name, body, steps,
            _dump({"workflow_env": workflow.get("env"), "job": body}),
            triggers,
            _guards(str(body.get("if", ""))) or any(dumped[needed] for needed in before),
        )


def _uses(step: dict) -> str:
    return str(step.get("uses") or "")


def _with(step: dict) -> dict:
    return as_dict(step.get("with"))


# ─── An agent anyone can start ──────────────────────────────────────────

_HEADLESS_AGENT_RE = re.compile(
    r"(?:^|[\s;&|(])(?:claude\s[^\n|;&]{0,400}?(?:-p|--print)\b|gemini\s[^\n|;&]{0,400}?(?:-p|--prompt|--yolo|-y)\b|codex\s+exec\b|"
    r"agy\s[^\n|;&]{0,400}?-p\b|copilot\s[^\n|;&]{0,400}?(?:-p|--prompt)\b|cursor-agent\s[^\n|;&]{0,400}?(?:-p|--print)\b)"
)
_DISALLOWED_RE = re.compile(r"--disallowed-?tools[\s=]+(?:\"[^\"]*\"|'[^']*'|\S+)", re.IGNORECASE)
_BROAD_TOOL_RE = re.compile(r"\bBash(?!\w)(?!\()|\bBash\(\s*(?:\*|\*:\*|git:\*|gh:\*)\s*\)|\b(?:Write|Edit|WebFetch)\b(?!\()")
_AGENT_KEY_RE = re.compile(r"^(?:GITHUB_TOKEN|.*(?:ANTHROPIC|CLAUDE|GEMINI|GOOGLE|GCP|VERTEX|OPENAI|CODEX|BEDROCK).*)$", re.IGNORECASE)
_SECRET_REF_RE = re.compile(r"\bsecrets\.(\w+)")
_POWERFUL_SCOPES = ("contents", "actions", "packages", "deployments")


def _agent_step(step: dict) -> str:
    uses = _uses(step).lower()
    for prefix, name in (
        ("anthropics/claude-code-base-action", "claude-base"),
        ("anthropics/claude-code-action", "claude"),
        ("google-github-actions/run-gemini-cli", "gemini"),
        ("openai/codex-action", "codex"),
    ):
        if uses.startswith(prefix):
            return name
    return "command" if _HEADLESS_AGENT_RE.search(str(step.get("run") or "")) else ""


def _anyone(kind: str, step: dict) -> bool:
    """Whether this agent answers to people without write access. The vendors' defaults differ."""
    inputs = _with(step)
    if kind == "claude":
        return "*" in str(inputs.get("allowed_non_write_users", "")) or str(inputs.get("allowed_bots", "")).strip() == "*"
    if kind == "codex":
        return "*" in str(inputs.get("allow-users", ""))
    return True  # run-gemini-cli, the base action and a bare command check nobody


def _power(kind: str, step: dict, job: Job, workflow: dict) -> list[str]:
    reasons = []
    inputs = _with(step)
    if kind.startswith("claude"):
        granted = _DISALLOWED_RE.sub(" ", " ".join(str(inputs.get(k, "")) for k in ("claude_args", "allowed_tools", "settings")))
        if _BROAD_TOOL_RE.search(granted) or re.search(r"dangerously-skip-permissions|bypassPermissions", granted):
            reasons.append("may run any command or change files")
    elif kind == "gemini":
        settings = as_dict(parse_config("settings.json", str(inputs.get("settings") or "{}")))
        allowed = as_dict(settings.get("tools")).get("core", settings.get("coreTools"))
        if not isinstance(allowed, list) or "run_shell_command" in allowed:
            reasons.append("may use every tool, the shell included")
    elif kind == "codex":
        if inputs.get("safety-strategy") == "unsafe" and "windows" not in str(job.body.get("runs-on", "")).lower():
            reasons.append("runs without reduced privileges")
        if inputs.get("sandbox") == "danger-full-access":
            reasons.append("runs without a sandbox")
    elif AGENT_WITHOUT_APPROVALS_RE.search(str(step.get("run") or "")):
        reasons.append("runs with approval prompts switched off")

    permissions = job.body.get("permissions", workflow.get("permissions"))
    scopes = as_dict(permissions)
    if permissions == "write-all" or any(scopes.get(s) == "write" for s in _POWERFUL_SCOPES):
        reasons.append("holds a token that can change the repository")
    others = sorted({name for name in _SECRET_REF_RE.findall(job.text) if not _AGENT_KEY_RE.match(name)})
    if others:
        reasons.append(f"shares its job with other secrets ({listed(others)})")
    return reasons


def _open_agents(path: str, text: str, workflow: dict, jobs: list[Job]) -> Iterator[Finding]:
    for job in jobs:
        for step in job.steps:
            kind = _agent_step(step) if job.outside else ""
            if not kind or _AUTHOR_CHECK_RE.search(str(step.get("if", ""))) or not _anyone(kind, step):
                continue
            reasons = _power(kind, step, job, workflow)
            if not reasons:
                continue
            yield finding(
                id="cas-ci-open-agent",
                title="Anyone can start a coding agent that has real access to this repository",
                description=(
                    f"Job `{label(job.name, 'unnamed')}` in `{path}` starts an agent on {listed(sorted(job.triggers & _OUTSIDE_TRIGGERS))}, "
                    f"which people outside the team can trigger, and the agent {'; it '.join(reasons)}. Text in an issue or "
                    "comment is enough to steer it. Let only people with write access start it, or give it no shell, no "
                    "write permission and no other secrets."
                ),
                path=path,
                impact="gap",
                dims=["security", "access_control", "supply_chain"],
                severity="critical",
                line=line_of(text, _uses(step) or str(step.get("run", "")).strip().split("\n")[0]),
                evidence=f"job {label(job.name, 'unnamed')}",
            )
            break


# ─── An outsider's code, run with the repository's access ───────────────

_HEAD_REF_RE = re.compile(
    r"pull_request\.head\.(?:sha|ref)|github\.head_ref|refs/pull/|workflow_run\.head_(?:sha|branch)|head\.repo\.full_name",
)
_RUN_FETCH_RE = re.compile(
    r"\bgh\s+pr\s+checkout\b|\bgit\s+(?:fetch|checkout|clone|switch|pull)\b[^\n]{0,400}(?:refs/pull|pull/|pull_request\.head|head_ref|head_branch)"
)
_EXECUTES_RE = re.compile(
    r"\b(?:npm|pnpm|yarn|bun)\s+(?:ci|i|install|run|test|exec|start|build|publish|pack)\b|\b(?:npx|bunx|uvx)\s|"
    r"\bpip3?\s+install\b|\buv\s+(?:sync|run|pip|build)\b|\bpoetry\s+(?:install|run)\b|\b(?:pytest|tox|nox)\b|"
    r"(?:^|[\s;&|])make\b|\bcargo\s+(?:build|test|run)\b|\bgo\s+(?:build|test|run|generate)\b|\b(?:mvn|gradle|gradlew)\b|"
    r"\bdocker\s+(?:build|compose)\b|(?:^|[\s;&|])\./[\w.-]|\b(?:bash|sh|node|python3?|ruby|php)\s+[\w./-]+\.\w+",
    re.MULTILINE,
)
_FIRST_GUARDED = {2: (2, 8, 0), 3: (3, 7, 0), 4: (4, 4, 0), 5: (5, 1, 0), 6: (6, 1, 0)}
_VERSION_RE = re.compile(r"v?(\d+)(?:\.(\d+))?(?:\.(\d+))?$")


def _version(reference: str) -> tuple[int, ...] | None:
    match = _VERSION_RE.match(reference)
    return tuple(int(p) for p in match.groups() if p is not None) if match else None


def _pinned_version(text: str, uses: str) -> tuple[int, ...] | None:
    """The version of ``owner/action@ref``; for a commit, the one in its trailing comment."""
    reference = uses.partition("@")[2]
    if re.fullmatch(r"[0-9a-f]{40}", reference):
        comment = re.search(re.escape(uses) + r"[\"']?[ \t]*#[ \t]*(v?[\d.]+)", text)
        return _version(comment.group(1)) if comment else None
    return _version(reference)


def _refuses_forks(text: str, step: dict) -> bool:
    """True when this checkout has GitHub's refusal to fetch a fork, and keeps it on."""
    if str(_with(step).get("allow-unsafe-pr-checkout", "")).lower() == "true":
        return False
    version = _pinned_version(text, _uses(step))
    if version is None:
        return False
    if version[0] >= 7:
        return True
    first = _FIRST_GUARDED.get(version[0])
    # A bare major tag (`v4`) moved forward and has the refusal.
    return first is not None and (len(version) == 1 or version + (0,) * (3 - len(version)) >= first)


def _fetches_outside_code(text: str, step: dict, triggers: frozenset[str]) -> bool:
    inputs = _with(step)
    if _uses(step).lower().startswith("actions/checkout@"):
        if not _HEAD_REF_RE.search(f"{inputs.get('ref', '')} {inputs.get('repository', '')}"):
            return False
        return bool((triggers & _OUTSIDE_TRIGGERS) - _GUARDED_TRIGGERS) or not _refuses_forks(text, step)
    return bool(_RUN_FETCH_RE.search(str(step.get("run") or "")))


def _runs_in(step: dict, folder: str) -> bool:
    """Whether a later step runs code from ``folder`` (the workspace itself when empty)."""
    run = str(step.get("run") or "")
    if folder:
        there = str(step.get("working-directory", "")).strip("./").startswith(folder) or f"cd {folder}" in run or f"{folder}/" in run
        return there and bool(_EXECUTES_RE.search(run))
    return bool(_EXECUTES_RE.search(run)) or _uses(step).startswith("./") or bool(_agent_step(step))


def _outside_code(path: str, text: str, jobs: list[Job]) -> Iterator[Finding]:
    for job in jobs:
        if not job.outside:
            continue
        for index, step in enumerate(job.steps):
            if not _fetches_outside_code(text, step, job.triggers):
                continue
            folder = str(_with(step).get("path", "")).strip("./")
            later = job.steps[index:] if step.get("run") else job.steps[index + 1:]
            if not any(_runs_in(s, folder) for s in later):
                continue
            yield finding(
                id="cas-ci-outside-code",
                title="Workflow runs code from an outside pull request with this repository's access",
                description=(
                    f"Job `{label(job.name, 'unnamed')}` in `{path}` runs on {listed(sorted(job.triggers & _OUTSIDE_TRIGGERS))}, fetches the "
                    "pull request's code and then runs it. The author of that pull request controls what runs, next to "
                    "this repository's token and secrets. Use `on: pull_request` for building and testing, or check the "
                    "code out with `path:` and never run it. Update `actions/checkout` too: newer releases refuse this."
                ),
                path=path,
                impact="gap",
                dims=["security", "supply_chain", "access_control"],
                severity="critical",
                line=line_of(text, _uses(step) or str(step.get("run", "")).strip().split("\n")[0]),
                evidence=f"job {label(job.name, 'unnamed')}",
            )
            break


# ─── An outsider's words in a shell command ─────────────────────────────

_EXPRESSION_RE = re.compile(r"\$\{\{([^}]{1,500})\}\}", re.DOTALL)
# Names the maintainers control, even on a trigger outsiders can fire.
_MAINTAINER_TEXT_RE = re.compile(
    r"github\.event\.(?:pull_request\.base|repository|organization|enterprise|installation)\b(?:\.[\w\[\]*]+){0,6}"
    r"|github\.(?:repository|repository_owner|base_ref)\b"
)
# The endings GitHub documents as free text an outsider controls.
_OUTSIDE_TEXT_RE = re.compile(
    r"github\.head_ref\b|github\.event\.(?:[\w\[\]*]+\.)*(?:body|default_branch|email|head_ref|head_branch|label|message|name|page_name|ref|title)\b"
    r"|steps\.[\w-]+\.outputs\.\w*(?:branch|head_ref|title|body)\w*"
)


def _script_injection(path: str, text: str, jobs: list[Job]) -> Iterator[Finding]:
    for job in jobs:
        if not job.outside:
            continue
        agents = {str(s.get("id")) for s in job.steps if s.get("id") and _agent_step(s)}
        for step in job.steps:
            script = str(step.get("run") or (_with(step).get("script") if "github-script@" in _uses(step) else "") or "")
            for match in _EXPRESSION_RE.finditer(script):
                expression = _MAINTAINER_TEXT_RE.sub("", match.group(1))
                from_agent = any(f"steps.{a}.outputs" in expression for a in agents)
                if not (from_agent or _OUTSIDE_TEXT_RE.search(expression)):
                    continue
                yield finding(
                    id="cas-ci-script-injection",
                    title="Workflow pastes text from outside the team into a shell command",
                    description=(
                        f"Job `{label(job.name, 'unnamed')}` in `{path}` puts {'the agent' if from_agent else 'an issue, comment or branch'}"
                        f"{chr(39)}s text straight into a script. Whoever writes that text can add commands of their own. "
                        "Pass it through `env:` and use the variable in quotes."
                    ),
                    path=path,
                    impact="gap",
                    dims=["security", "supply_chain"],
                    severity="high",
                    line=line_of(text, match.group(0)),
                    evidence=f"job {label(job.name, 'unnamed')}",
                )
                return


# ─── Published problems ─────────────────────────────────────────────────


def _below(version: tuple[int, ...] | None, *fixed: int) -> bool:
    """An exact version older than ``fixed``. A moving tag (`v1`) is never below it."""
    return version is not None and len(version) == 3 and version < fixed


def _known_problem(uses: str, version: tuple[int, ...] | None) -> str:
    """Why this action reference has a published problem, or ``""``.

    Only a version that can be read and is known to be affected is reported.
    """
    action, _, reference = uses.lower().partition("@")
    if action == "anthropics/claude-code-action":
        if reference == "beta" or (version and version[0] == 0):
            return "it no longer receives security fixes (GHSA-3p87-cmgv-85j2); use `@v1`"
        if _below(version, 1, 0, 298):
            return "it is older than 1.0.298, which fixed GHSA-3p87-cmgv-85j2"
    if action == "google-github-actions/run-gemini-cli" and _below(version, 0, 1, 22):
        return "it is older than 0.1.22, which fixed CVE-2026-12537"
    if action in {"actions-cool/issues-helper", "actions-cool/maintain-one-comment"}:
        return "its tags were moved to malicious code on 18 May 2026, and GitHub disabled the repository"
    if action == "aquasecurity/trivy-action" and _below(version, 0, 35, 0):
        return "its tags below 0.35.0 were moved to malicious code on 19 March 2026 (CVE-2026-33634)"
    if action == "aquasecurity/setup-trivy" and _below(version, 0, 2, 6):
        return "its tags below 0.2.6 were moved to malicious code on 19 March 2026 (CVE-2026-33634)"
    if action.endswith("/deploy-pipeline-action"):
        return "the AI Hulud worm added an action of this name to the repositories it took over"
    return ""


def _known_bad(path: str, text: str, jobs: list[Job]) -> Iterator[Finding]:
    seen: set[str] = set()
    for job in jobs:
        for step in job.steps:
            uses = _uses(step)
            problem = _known_problem(uses, _pinned_version(text, uses))
            if problem and uses not in seen:
                seen.add(uses)
                yield finding(
                    id="cas-ci-known-bad-action",
                    title="Workflow uses an action version with a published security problem",
                    description=(
                        f"`{label(uses[:120], 'an action')}` in `{path}`: {problem}. Update or remove it. If it ran on content from people "
                        f"outside the team, replace the secrets that job could read. Checked against a short list as of {KNOWN_BAD_AS_OF}."
                    ),
                    path=path,
                    impact="gap",
                    dims=["supply_chain", "security"],
                    severity="high",
                    line=line_of(text, uses),
                    evidence=label(uses[:120], "an action"),
                )


def _single_settings(path: str, text: str, workflow: dict, jobs: list[Job]) -> Iterator[Finding]:
    exported = re.search(r"toJSON\(\s*secrets\s*\)", text, re.IGNORECASE)
    if exported and any("secrets" in job.text for job in jobs):
        yield finding(
            id="cas-ci-all-secrets",
            title="Workflow hands every repository secret to one step",
            description=(
                f"`{path}` uses `toJSON(secrets)`, which passes all secrets at once, including ones added later. One bad "
                "dependency in that step takes them all. The ChainDrop worm planted a workflow built on this line. Name "
                "the secrets the step needs."
            ),
            path=path,
            impact="gap",
            dims=["security", "access_control"],
            severity="high",
            line=line_of(text, exported.group(0)),
            evidence="toJSON(secrets)",
        )
    writable = ("write", "write-only")
    if any(
        job.triggers & _OUTSIDE_TRIGGERS and job.body.get("cache-mode", workflow.get("cache-mode")) in writable for job in jobs
    ):
        yield finding(
            id="cas-ci-writable-cache",
            title="Workflow lets outsiders fill the build cache your releases use",
            description=(
                f"`{path}` sets `cache-mode` to write on a trigger people outside the team can fire. GitHub makes the cache "
                "read-only there because TanStack's release was poisoned this way on 11 May 2026. Remove the setting, and "
                "use `cache-mode: none` in the job that publishes."
            ),
            path=path,
            impact="gap",
            dims=["supply_chain", "security"],
            severity="high",
            line=line_of(text, "cache-mode"),
            evidence="cache-mode",
        )


def _unpinned(workflows: dict[str, tuple[str, list[Job]]], files: CodingAgentFiles) -> list[Finding]:
    """One note for the repository: third-party actions by tag, in jobs that hold something worth stealing."""
    if any(p.lower().endswith(".github/workflows/actions.lock") for p in files.lock_files):
        return []
    found: dict[str, str] = {}
    for path, (_text, jobs) in workflows.items():
        for job in jobs:
            worth_stealing = "secrets." in job.text or "write" in _dump(job.body.get("permissions"))
            for step in job.steps:
                uses = _uses(step)
                owner = uses.split("/", 1)[0].lower()
                if (
                    worth_stealing and "@" in uses and owner not in {"actions", "github", ".", "docker:"}
                    and not re.search(r"@(?:[0-9a-f]{40}|sha256:[0-9a-f]{64})$", uses)
                ):
                    found.setdefault(label(uses[:120], "an action whose reference is not shown"), path)
    if not found:
        return []
    return [finding(
        id="cas-ci-unpinned-action",
        title="Third-party actions follow a tag that its owner can move",
        description=(
            f"{listed(found)} {'runs' if len(found) == 1 else 'run'} next to secrets or a writable token. In 2026 attackers moved existing tags of several "
            "popular actions to malicious code. Pin each to a full commit (`owner/action@<40 characters> # v1.2.3`), or "
            "adopt `.github/workflows/actions.lock`."
        ),
        path=next(iter(found.values())),
        impact="neutral",
        dims=["supply_chain"],
        evidence=next(iter(found)),
    )]


# ─── Entry point ────────────────────────────────────────────────────────


def check_workflows(files: CodingAgentFiles) -> list[Finding]:
    out: list[Finding] = []
    workflows: dict[str, tuple[str, list[Job]]] = {}
    for path, text in sorted(files.texts.items()):
        if not _WORKFLOW_RE.search(path) or is_non_product_path(path):
            continue
        try:
            workflow = as_dict(parse_config(path, text))
            jobs = list(_jobs(workflow))
            if not jobs:
                continue
            out += [
                *_open_agents(path, text, workflow, jobs), *_outside_code(path, text, jobs), *_script_injection(path, text, jobs),
                *_known_bad(path, text, jobs), *_single_settings(path, text, workflow, jobs),
            ]
            workflows[path] = (text, jobs)
        except Exception:  # noqa: BLE001 - one odd workflow must not hide the others
            out.append(check_stopped([f"workflow `{path}`"], path))
    out.extend(_unpinned(workflows, files))
    return out
