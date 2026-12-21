"""Coding agents in CI, and the package settings that decide how fast a bad release gets in.

The safe workflows are the vendors' own examples (Anthropic's issue triage,
Google's Gemini triage, GitHub's fork checkout advice), reduced to the parts a
check reads. A check that flags those is wrong, however risky the key looks on
its own.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from scanner.analyzers.coding_agent_security import analyze_coding_agent_security
from scanner.orchestrator import build_analyzer_context

WORKFLOW = ".github/workflows/agent.yml"


def put(root: Path, rel: str, content: str) -> None:
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")


def findings(root: Path) -> list:
    return analyze_coding_agent_security(build_analyzer_context(root)).findings


def ids(root: Path, impact: str = "gap") -> set[str]:
    return {f.id for f in findings(root) if f.compliance_impact == impact}


def job(steps: str, *, on: str = "issues", permissions: str = "contents: read", extra: str = "") -> str:
    """A one-job workflow. ``steps`` is written at the indentation of a step list."""
    return (
        f"on:\n  {on}:\n\njobs:\n  agent:\n    runs-on: ubuntu-latest\n{extra}"
        f"    permissions:\n      {permissions}\n    steps:\n{steps}"
    )


# ─── An agent strangers can start ───────────────────────────────────────

CLAUDE_OPEN = """      - uses: anthropics/claude-code-action@v1
        with:
          allowed_non_write_users: "*"
          github_token: ${{ secrets.GITHUB_TOKEN }}
"""


@pytest.mark.parametrize(
    "workflow",
    [
        job(CLAUDE_OPEN + '          claude_args: --allowedTools "Bash,Read,Write"\n'),
        job(CLAUDE_OPEN + "          claude_args: --dangerously-skip-permissions\n"),
        job(CLAUDE_OPEN, permissions="contents: write"),
        job(CLAUDE_OPEN + "        env:\n          NPM: ${{ secrets.NPM_RELEASE_TOKEN }}\n"),
        job("      - uses: google-github-actions/run-gemini-cli@v0\n        with:\n          prompt: triage\n"),
        job(
            "      - uses: google-github-actions/run-gemini-cli@v0\n        with:\n          settings: |-\n"
            '            {"tools": {"core": ["run_shell_command"]}}\n'
        ),
        job('      - uses: openai/codex-action@v1\n        with:\n          allow-users: "*"\n          safety-strategy: unsafe\n'),
        job("      - run: claude -p --dangerously-skip-permissions \"$BODY\"\n", on="issue_comment"),
        job("      - run: codex exec --yolo \"$BODY\"\n", on="discussion_comment"),
    ],
)
def test_an_agent_anyone_can_start_with_real_power_is_reported(tmp_path: Path, workflow: str) -> None:
    put(tmp_path, WORKFLOW, workflow)
    assert "cas-ci-open-agent" in ids(tmp_path)


@pytest.mark.parametrize(
    "workflow",
    [
        # Anthropic's issue triage example.
        job(CLAUDE_OPEN, permissions="contents: read\n      issues: write"),
        # The default: only people with write access can start it.
        job('      - uses: anthropics/claude-code-action@v1\n        with:\n          claude_args: --allowedTools "Bash"\n',
            on="issue_comment", permissions="contents: write"),
        job(CLAUDE_OPEN + '          claude_args: --allowedTools "Bash(gh issue view:*)" --disallowedTools "Bash,Write"\n'),
        # Google's triage example: no tools, no checkout, an empty token.
        job(
            "      - uses: google-github-actions/run-gemini-cli@v0\n        env:\n          GITHUB_TOKEN: ''\n"
            "          GEMINI_CLI_TRUST_WORKSPACE: 'true'\n        with:\n          settings: |-\n"
            '            {"tools": {"core": []}}\n',
            permissions="contents: read\n      id-token: write",
        ),
        # Someone with write access has to be the author.
        job("      - uses: google-github-actions/run-gemini-cli@v0\n", on="issue_comment",
            extra="    if: contains(fromJSON('[\"OWNER\",\"MEMBER\"]'), github.event.comment.author_association)\n"),
        # A fork's pull request gets a read-only token and no secrets here.
        job("      - run: claude -p --dangerously-skip-permissions review\n", on="pull_request"),
        job("      - run: claude -p --dangerously-skip-permissions nightly\n", on="schedule"),
    ],
)
def test_the_vendors_safe_setups_are_not_reported(tmp_path: Path, workflow: str) -> None:
    put(tmp_path, WORKFLOW, workflow)
    assert ids(tmp_path) == set()


# ─── Running an outsider's code ─────────────────────────────────────────

HEAD = "          ref: ${{ github.event.pull_request.head.sha }}\n"
OLD = "      - uses: actions/checkout@v4.1.0\n        with:\n" + HEAD
BUILD = "      - run: npm ci && npm test\n"


@pytest.mark.parametrize(
    "workflow",
    [
        job(OLD + BUILD, on="pull_request_target"),
        job("      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2\n        with:\n" + HEAD + BUILD,
            on="pull_request_target"),
        job("      - uses: actions/checkout@v4\n        with:\n          allow-unsafe-pr-checkout: true\n" + HEAD + BUILD,
            on="pull_request_target"),
        job("      - run: gh pr checkout ${{ github.event.issue.number }}\n      - run: make\n", on="issue_comment"),
        # GitHub's guard does not cover comments.
        job("      - uses: actions/checkout@v4\n        with:\n          ref: refs/pull/${{ github.event.issue.number }}/head\n" + BUILD,
            on="issue_comment"),
        job(OLD + "      - uses: ./.github/actions/build\n", on="pull_request_target"),
        job(OLD + "      - uses: anthropics/claude-code-action@v1\n", on="pull_request_target"),
        job(OLD + "          path: pr\n      - run: npm ci\n        working-directory: pr\n", on="pull_request_target"),
    ],
)
def test_running_a_pull_requests_code_with_repository_access_is_reported(tmp_path: Path, workflow: str) -> None:
    put(tmp_path, WORKFLOW, workflow)
    assert "cas-ci-outside-code" in ids(tmp_path)


@pytest.mark.parametrize(
    "workflow",
    [
        job(OLD + BUILD, on="pull_request"),
        # The moving major tag received GitHub's refusal to check out a fork.
        job("      - uses: actions/checkout@v4\n        with:\n" + HEAD + BUILD, on="pull_request_target"),
        job("      - uses: actions/checkout@v5.1.0\n        with:\n" + HEAD + BUILD, on="pull_request_target"),
        # The base branch, which is the default.
        job("      - uses: actions/checkout@v4.1.0\n" + BUILD, on="pull_request_target"),
        # Checked out as data next to the trusted code.
        job(OLD + "          path: pr-head\n      - uses: anthropics/claude-code-action@v1\n"
            "        with:\n          claude_args: --add-dir pr-head\n", on="pull_request_target"),
        job(OLD + "      - run: echo done\n", on="pull_request_target"),
        job(OLD + BUILD, on="pull_request_target",
            extra="    if: github.event.pull_request.head.repo.full_name == github.repository\n"),
    ],
)
def test_safe_checkouts_are_not_reported(tmp_path: Path, workflow: str) -> None:
    put(tmp_path, WORKFLOW, workflow)
    assert ids(tmp_path) == set()


# ─── Outside text in a shell command ────────────────────────────────────


@pytest.mark.parametrize(
    ("on", "run"),
    [
        ("issues", 'echo "${{ github.event.issue.title }}"'),
        ("issue_comment", "echo ${{ github.event.comment.body }}"),
        ("pull_request_target", "git switch ${{ github.head_ref }}"),
        ("pull_request_target", "echo ${{ toJSON(github.event.pull_request.body) }}"),
        ("workflow_run", "echo ${{ github.event.workflow_run.head_branch }}"),
        ("issue_comment", "git push origin ${{ steps.check.outputs.pr_branch }}"),
    ],
)
def test_outside_text_in_a_shell_command_is_reported(tmp_path: Path, on: str, run: str) -> None:
    put(tmp_path, WORKFLOW, job(f"      - run: |\n          {run}\n", on=on))
    hit = next(f for f in findings(tmp_path) if f.id == "cas-ci-script-injection")
    assert hit.line_number == 11


def test_outside_text_in_a_github_script_step_is_reported(tmp_path: Path) -> None:
    put(tmp_path, WORKFLOW, job(
        "      - uses: actions/github-script@v8\n        with:\n          script: console.log(`${{ github.event.issue.title }}`)\n"
    ))
    assert "cas-ci-script-injection" in ids(tmp_path)


@pytest.mark.parametrize(
    "workflow",
    [
        job('      - run: echo "$TITLE"\n        env:\n          TITLE: ${{ github.event.issue.title }}\n'),
        job("      - run: gh pr view ${{ github.event.pull_request.number }}\n", on="pull_request_target"),
        job("      - run: echo ${{ github.event.pull_request.head.sha }}\n", on="pull_request_target"),
        job("      - run: echo ${{ github.head_ref }}\n", on="pull_request"),
        job("      - run: echo ${{ steps.check.outputs.pr_number }}\n", on="issue_comment"),
    ],
)
def test_text_passed_safely_is_not_reported(tmp_path: Path, workflow: str) -> None:
    put(tmp_path, WORKFLOW, workflow)
    assert ids(tmp_path) == set()


# ─── Known-bad versions ─────────────────────────────────────────────────


@pytest.mark.parametrize(
    "uses",
    [
        "anthropics/claude-code-action@beta",
        "anthropics/claude-code-action@v0.0.63",
        "anthropics/claude-code-action@v1.0.119",
        "anthropics/claude-code-action@0123456789012345678901234567890123456789 # v1.0.200",
        "google-github-actions/run-gemini-cli@v0.1.21",
        "actions-cool/issues-helper@v3",
        "aquasecurity/trivy-action@0.28.0",
        "aquasecurity/setup-trivy@v0.2.3",
        "someone/deploy-pipeline-action@v1",
    ],
)
def test_an_action_with_a_published_problem_is_reported(tmp_path: Path, uses: str) -> None:
    put(tmp_path, WORKFLOW, job(f"      - uses: {uses}\n", on="push"))
    assert "cas-ci-known-bad-action" in ids(tmp_path)


@pytest.mark.parametrize(
    "uses",
    [
        "anthropics/claude-code-action@v1",
        "anthropics/claude-code-action@v1.0.298",
        "anthropics/claude-code-action@v1.1.0",
        "google-github-actions/run-gemini-cli@v0",
        "google-github-actions/run-gemini-cli@v0.1.22",
        "aquasecurity/trivy-action@0.35.0",
        "aquasecurity/setup-trivy@v0.2.6",
    ],
)
def test_fixed_and_moving_versions_are_not_reported(tmp_path: Path, uses: str) -> None:
    put(tmp_path, WORKFLOW, job(f"      - uses: {uses}\n", on="push"))
    assert ids(tmp_path) == set()


def test_exporting_every_secret_is_reported(tmp_path: Path) -> None:
    put(tmp_path, WORKFLOW, job("      - run: ./x.sh\n        env:\n          ALL: ${{ toJSON(secrets) }}\n", on="push"))
    assert "cas-ci-all-secrets" in ids(tmp_path)


def test_a_writable_cache_for_outsiders_is_reported(tmp_path: Path) -> None:
    put(tmp_path, WORKFLOW, "cache-mode: write\n" + job("      - run: echo hi\n", on="pull_request_target"))
    assert "cas-ci-writable-cache" in ids(tmp_path)
    put(tmp_path, WORKFLOW, "cache-mode: write\n" + job("      - run: echo hi\n", on="push"))
    assert ids(tmp_path) == set()


def test_third_party_actions_by_tag_next_to_secrets_are_a_next_step_not_a_gap(tmp_path: Path) -> None:
    put(tmp_path, WORKFLOW, job(
        "      - uses: actions/checkout@v4\n      - uses: some/deploy@v2\n        with:\n          token: ${{ secrets.DEPLOY }}\n",
        on="push",
    ))
    assert ids(tmp_path) == set()
    note = next(f for f in findings(tmp_path) if f.id == "cas-ci-unpinned-action")
    assert "some/deploy@v2" in note.description and "actions/checkout" not in note.description
    put(tmp_path, ".github/workflows/actions.lock", "{}")
    assert "cas-ci-unpinned-action" not in ids(tmp_path, "neutral")


@pytest.mark.parametrize("text", ["", "- a\n- b\n", "on: push\njobs: 3\n", "on: push\njobs:\n  a:\n    steps: [1, {run: 3}]\n", "{{{"])
def test_a_malformed_workflow_is_passed_over(tmp_path: Path, text: str) -> None:
    put(tmp_path, WORKFLOW, text)
    assert {f.id for f in findings(tmp_path)} <= {"cas-not-checked"}


# ─── Package manager settings ───────────────────────────────────────────


@pytest.mark.parametrize(
    ("path", "text"),
    [
        (".npmrc", "registry=https://registry.npmjs.org/\ndangerously-allow-all-scripts=true\n"),
        (".npmrc", "min-release-age = 0\n"),
        (".npmrc", "allow-git=all\n"),
        ("pnpm-workspace.yaml", "dangerouslyAllowAllBuilds: true\n"),
        ("pnpm-workspace.yaml", "minimumReleaseAge: 0\n"),
        ("pnpm-workspace.yaml", "strictDepBuilds: false\n"),
        (".yarnrc.yml", "npmMinimalAgeGate: 0\n"),
        (".yarnrc.yml", "enableScripts: true\n"),
        ("bunfig.toml", "[install]\nminimumReleaseAge = 0\n"),
    ],
)
def test_a_switched_off_package_protection_is_reported(tmp_path: Path, path: str, text: str) -> None:
    put(tmp_path, path, text)
    assert "cas-pkg-protection-off" in ids(tmp_path)


def test_a_waiting_period_in_the_wrong_unit_is_reported(tmp_path: Path) -> None:
    """pnpm counts minutes, so the 7 somebody meant as days is seven minutes."""
    put(tmp_path, "pnpm-workspace.yaml", "minimumReleaseAge: 7\n")
    hit = next(f for f in findings(tmp_path) if f.id == "cas-pkg-protection-off")
    assert "7 minutes" in hit.description


@pytest.mark.parametrize(
    ("path", "text"),
    [
        (".npmrc", "min-release-age=7\nignore-scripts=true\n# allow-git=all\n"),
        ("pnpm-workspace.yaml", "minimumReleaseAge: 10080\nallowBuilds:\n  esbuild: true\n"),
        (".yarnrc.yml", 'npmMinimalAgeGate: "7d"\nenableScripts: false\n'),
        ("bunfig.toml", "[install]\nminimumReleaseAge = 604800\n"),
        ("uv.toml", 'exclude-newer = "1 week"\n'),
        ("pyproject.toml", '[tool.uv]\nexclude-newer = "P7D"\n'),
    ],
)
def test_a_waiting_period_is_credited(tmp_path: Path, path: str, text: str) -> None:
    put(tmp_path, path, text)
    assert ids(tmp_path) == set()
    assert "cas-pkg-waiting-period" in ids(tmp_path, "positive")


@pytest.mark.parametrize(("lock", "named"), [("package-lock.json", "npm"), ("bun.lock", "Bun"), ("uv.lock", "uv")])
def test_a_missing_waiting_period_is_a_next_step_not_a_gap(tmp_path: Path, lock: str, named: str) -> None:
    put(tmp_path, lock, "x")
    assert ids(tmp_path) == set()
    note = next(f for f in findings(tmp_path) if f.id == "cas-pkg-no-waiting-period")
    assert named in note.description


@pytest.mark.parametrize("lock", ["pnpm-lock.yaml", "yarn.lock"])
def test_managers_that_wait_by_default_are_not_mentioned(tmp_path: Path, lock: str) -> None:
    put(tmp_path, lock, "x")
    assert findings(tmp_path) == []


# ─── Found in review ────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "run",
    [
        "echo ${{ github.event.pull_request.base.ref }}",
        "echo ${{ github.event.repository.name }}",
        "echo ${{ github.event.pull_request.base.repo.full_name }}",
    ],
)
def test_names_the_maintainers_control_are_not_outside_text(tmp_path: Path, run: str) -> None:
    put(tmp_path, WORKFLOW, job(f"      - run: {run}\n", on="pull_request_target"))
    assert "cas-ci-script-injection" not in ids(tmp_path)


def test_an_author_check_on_one_side_of_an_or_does_not_guard_the_job(tmp_path: Path) -> None:
    put(tmp_path, WORKFLOW, job(
        "      - run: claude -p --dangerously-skip-permissions \"$BODY\"\n", on="issue_comment",
        extra="    if: github.event.comment.author_association == 'OWNER' || github.event_name == 'issues'\n",
    ))
    assert "cas-ci-open-agent" in ids(tmp_path)


def test_author_checks_on_both_sides_of_an_or_still_guard_it(tmp_path: Path) -> None:
    put(tmp_path, WORKFLOW, job(
        "      - run: claude -p --dangerously-skip-permissions \"$BODY\"\n", on="issue_comment",
        extra="    if: (github.event.comment.author_association == 'OWNER' || "
        "github.event.comment.author_association == 'MEMBER') && github.event_name == 'issue_comment'\n",
    ))
    assert ids(tmp_path) == set()


def test_one_action_pinned_by_tag_reads_as_one(tmp_path: Path) -> None:
    put(tmp_path, ".github/workflows/x.yml", (
        "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - uses: someone/action@v1\n        with:\n          token: ${{ secrets.TOKEN }}\n"
    ))
    (item,) = [f for f in analyze_coding_agent_security(build_analyzer_context(tmp_path)).findings
               if f.id == "cas-ci-unpinned-action"]
    assert "`someone/action@v1` runs next to secrets" in item.description

