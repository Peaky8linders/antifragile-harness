"""Review coverage: agent review and threat model across a set of repositories.

Why these tests exist:

* **The number is only what a repository can show.** The metric is "the share of
  repositories with a required agent review and a current threat model". A
  checkout shows whether a review workflow runs on pull requests and when the
  threat model last changed. It does not show whether the host requires the
  check before a merge, so the report must say that part was not checked and
  must never count a reviewer's config file as a review that runs.
* **A stale threat model is not a current one.** A file written once and left
  behind while the repository moved on would otherwise count the same as one
  kept up to date.
* **A baseline needs a date.** The second run is only useful if the first one
  says when it was taken and the two can be compared repository by repository.
* **A commented-out step, or a workflow GitHub would never run, is not evidence.**
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from datetime import UTC, date, datetime
from pathlib import Path

import pytest

from scanner.cli import main
from scanner.review_coverage import (
    ReviewCoverageReport,
    compare_review_coverage,
    detect_review,
    find_repositories,
    find_threat_model,
    format_review_coverage,
    review_coverage,
    threat_model_state,
)

PLUGIN_STEP = "anthropics/claude-plugins-official/plugins/claude-security@0fbfda5a91f4adc311daca25acc99132f40f0b6e"


def _workflow(uses: str, trigger: str = "pull_request") -> str:
    return (
        "name: Security review\n"
        f"on:\n  {trigger}:\n"
        "jobs:\n  review:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - uses: actions/checkout@v4\n"
        f"      - uses: {uses}\n"
    )


# ─── Agent review ───────────────────────────────────────────────────────


def test_plugin_review_on_pull_requests_counts() -> None:
    state, evidence = detect_review({".github/workflows/security.yml": _workflow(PLUGIN_STEP)}, [])

    assert state == "on_pull_requests"
    assert [(e.tool, e.file_path, e.on_pull_request) for e in evidence] == [
        ("Claude Security plugin", ".github/workflows/security.yml", True)
    ]


@pytest.mark.parametrize(
    ("uses", "tool"),
    [
        ("anthropics/claude-code-security-review@main", "Claude Code security review action"),
        ("anthropics/claude-code-action@v1", "Claude Code action"),
        ("qodo-ai/pr-agent@main", "Qodo PR-Agent"),
    ],
)
def test_other_review_actions_are_recognised(uses: str, tool: str) -> None:
    state, evidence = detect_review({".github/workflows/review.yaml": _workflow(uses)}, [])

    assert state == "on_pull_requests"
    assert evidence[0].tool == tool


def test_review_workflow_that_never_sees_a_pull_request_does_not_count() -> None:
    workflow = _workflow("anthropics/claude-code-action@v1", trigger="issue_comment")

    state, evidence = detect_review({".github/workflows/claude.yml": workflow}, [])

    assert state == "workflow_not_on_pull_requests"
    assert evidence[0].on_pull_request is False


def test_commented_out_review_step_is_not_evidence() -> None:
    workflow = _workflow("actions/setup-python@v5") + f"      # - uses: {PLUGIN_STEP}\n"

    assert detect_review({".github/workflows/ci.yml": workflow}, []) == ("not_found", [])


def test_workflow_outside_the_root_workflows_folder_is_not_evidence() -> None:
    # GitHub only runs workflows in the repository's own .github/workflows.
    workflows = {"examples/app/.github/workflows/security.yml": _workflow(PLUGIN_STEP)}

    assert detect_review(workflows, []) == ("not_found", [])


def test_reviewer_config_alone_is_reported_but_is_not_a_running_review() -> None:
    state, evidence = detect_review({}, [".coderabbit.yaml", "README.md"])

    assert state == "app_config_only"
    assert [(e.tool, e.kind) for e in evidence] == [("CodeRabbit", "app_config")]


def test_a_running_workflow_outranks_a_config_file() -> None:
    state, evidence = detect_review(
        {".github/workflows/security.yml": _workflow(PLUGIN_STEP)}, [".pr_agent.toml"]
    )

    assert state == "on_pull_requests"
    assert {e.tool for e in evidence} == {"Claude Security plugin", "Qodo Merge"}


# ─── Threat model ───────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "path",
    ["THREAT_MODEL.md", "docs/threat-model.md", ".claude-security/threat-model.md", "security/ThreatModel.md"],
)
def test_threat_model_is_found_where_teams_keep_it(path: str) -> None:
    assert find_threat_model(["README.md", path, "src/app.py"]) == path


def test_threat_model_in_a_test_fixture_is_not_the_repository_s_own() -> None:
    assert find_threat_model(["tests/fixtures/THREAT_MODEL.md", "README.md"]) == ""


def test_root_threat_model_is_preferred_over_a_deeper_one() -> None:
    assert find_threat_model(["docs/threat-model.md", "THREAT_MODEL.md"]) == "THREAT_MODEL.md"


def test_threat_model_changed_after_the_code_is_current() -> None:
    assert threat_model_state(date(2026, 12, 1), date(2026, 11, 1), 90) == ("current", 0)


def test_threat_model_a_month_behind_is_current_within_the_window() -> None:
    assert threat_model_state(date(2026, 11, 1), date(2026, 12, 1), 90) == ("current", 30)


def test_threat_model_left_behind_is_stale() -> None:
    assert threat_model_state(date(2026, 1, 10), date(2026, 9, 1), 90) == ("stale", 234)


def test_threat_model_without_history_has_unknown_age() -> None:
    assert threat_model_state(None, date(2026, 9, 1), 90) == ("age_unknown", None)


# ─── Repositories on disk ───────────────────────────────────────────────

needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")


def _git(repo: Path, *args: str, when: str = "2026-06-01T12:00:00+00:00") -> None:
    env = {**os.environ, "GIT_AUTHOR_DATE": when, "GIT_COMMITTER_DATE": when}
    subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
         "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false", *args],
        cwd=repo, env=env, check=True, capture_output=True,
    )


def _repo(parent: Path, name: str, commits: list[tuple[str, dict[str, str]]]) -> Path:
    """Create a git repository from ``(commit time, {path: content})`` steps."""
    repo = parent / name
    repo.mkdir(parents=True)
    _git(repo, "init", "-q", "-b", "main")
    for when, files in commits:
        for rel, content in files.items():
            target = repo / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
        _git(repo, "add", "-A", when=when)
        _git(repo, "commit", "-q", "-m", "change", when=when)
    return repo


@pytest.fixture
def estate(tmp_path: Path) -> Path:
    """Three repositories and one plain folder under one parent."""
    root = tmp_path / "estate"
    _repo(root, "api", [
        ("2026-11-20T10:00:00+00:00", {
            ".github/workflows/security.yml": _workflow(PLUGIN_STEP),
            "THREAT_MODEL.md": "# Threat model\n",
            "app.py": "print('v1')\n",
        }),
        ("2026-12-10T10:00:00+00:00", {"app.py": "print('v2')\n"}),
    ])
    _repo(root, "billing", [
        ("2026-01-10T10:00:00+00:00", {
            ".github/workflows/security.yml": _workflow(PLUGIN_STEP),
            "docs/threat-model.md": "# Threat model\n",
        }),
        ("2026-09-01T10:00:00+00:00", {"ledger.py": "TOTAL = 0\n"}),
    ])
    _repo(root, "website", [("2026-12-01T10:00:00+00:00", {"index.html": "<p>hello</p>\n"})])
    (root / "notes").mkdir()
    (root / "notes" / "todo.md").write_text("not a repository\n", encoding="utf-8")
    return root


@needs_git
def test_a_folder_of_repositories_is_listed_without_plain_folders(estate: Path) -> None:
    assert [p.name for p in find_repositories(estate)] == ["api", "billing", "website"]


@needs_git
def test_a_single_repository_is_its_own_set(estate: Path) -> None:
    assert find_repositories(estate / "api") == [(estate / "api").resolve()]


def test_a_folder_with_no_repository_is_an_error(tmp_path: Path) -> None:
    (tmp_path / "plain").mkdir()

    with pytest.raises(ValueError, match="No git repository"):
        find_repositories(tmp_path)


@needs_git
def test_coverage_counts_only_repositories_with_both(estate: Path) -> None:
    report = review_coverage(estate, now=datetime(2026, 12, 20, 9, 0, tzinfo=UTC))

    by_name = {r.name: r for r in report.repositories}
    assert (by_name["api"].review, by_name["api"].threat_model) == ("on_pull_requests", "current")
    assert (by_name["billing"].review, by_name["billing"].threat_model) == ("on_pull_requests", "stale")
    assert by_name["billing"].days_behind == 234
    assert (by_name["website"].review, by_name["website"].threat_model) == ("not_found", "missing")
    assert (report.total, report.with_review, report.with_current_threat_model, report.with_both) == (3, 2, 1, 1)


@needs_git
def test_the_window_for_current_can_be_changed(estate: Path) -> None:
    report = review_coverage(estate, max_age_days=365)

    assert report.with_current_threat_model == 2
    assert report.threat_model_max_age_days == 365


@needs_git
def test_report_carries_the_time_it_was_measured(estate: Path) -> None:
    report = review_coverage(estate, now=datetime(2026, 12, 20, 9, 0, tzinfo=UTC))

    assert report.measured_at == "2026-12-20T09:00:00+00:00"


@needs_git
def test_report_says_required_status_was_not_checked(estate: Path) -> None:
    report = review_coverage(estate)

    assert report.required_status == "not_checked"
    assert any("required" in item.lower() for item in report.not_checked)


@needs_git
def test_uncommitted_threat_model_has_unknown_age_and_is_not_counted(estate: Path) -> None:
    (estate / "website" / "THREAT_MODEL.md").write_text("# Draft\n", encoding="utf-8")

    report = review_coverage(estate)

    website = next(r for r in report.repositories if r.name == "website")
    assert website.threat_model == "age_unknown"
    assert report.with_current_threat_model == 1


# ─── Report text and comparison ─────────────────────────────────────────


@needs_git
def test_markdown_states_the_share_each_repository_and_the_limit(estate: Path) -> None:
    text = format_review_coverage(review_coverage(estate, now=datetime(2026, 12, 20, 9, 0, tzinfo=UTC)))

    assert "1 of 3" in text
    assert "2026-12-20" in text
    for name in ("api", "billing", "website"):
        assert f"`{name}`" in text
    assert "234 days" in text
    assert "not checked" in text.lower()
    assert "not affiliated with Anthropic" in text
    for word in ("compliant", "certified"):
        assert word not in text.lower()


@needs_git
def test_second_run_shows_what_changed_since_the_first(estate: Path) -> None:
    first = review_coverage(estate, now=datetime(2026, 12, 20, 9, 0, tzinfo=UTC))
    (estate / "billing" / "docs" / "threat-model.md").write_text("# Threat model, revised\n", encoding="utf-8")
    _git(estate / "billing", "add", "-A", when="2026-12-28T10:00:00+00:00")
    _git(estate / "billing", "commit", "-q", "-m", "revise", when="2026-12-28T10:00:00+00:00")
    shutil.rmtree(estate / "notes")
    _repo(estate, "notes", [("2026-12-29T10:00:00+00:00", {"todo.md": "now a repository\n"})])
    second = review_coverage(estate, now=datetime(2027, 1, 5, 9, 0, tzinfo=UTC))

    changes = compare_review_coverage(first, second)

    assert changes[0] == "Both in place: 1 of 3 on 2026-12-20, 2 of 4 on 2027-01-05."
    assert "`billing`: threat model went from Stale to Current." in changes
    assert "`notes`: new in this run." in changes
    assert not any("`api`" in line for line in changes)


@needs_git
def test_comparison_with_no_change_says_so(estate: Path) -> None:
    report = review_coverage(estate, now=datetime(2026, 12, 20, 9, 0, tzinfo=UTC))

    assert compare_review_coverage(report, report) == [
        "Both in place: 1 of 3 on 2026-12-20, 1 of 3 on 2026-12-20.",
        "No repository changed.",
    ]


# ─── Command line ───────────────────────────────────────────────────────


@needs_git
def test_cli_prints_the_report_as_json(estate: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--review-coverage", str(estate)]) == 0

    report = ReviewCoverageReport.model_validate(json.loads(capsys.readouterr().out))
    assert (report.total, report.with_both) == (3, 1)


@needs_git
def test_cli_markdown_and_window(estate: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--review-coverage", "--markdown", "--threat-model-max-age", "365", str(estate)]) == 0

    out = capsys.readouterr().out
    assert out.startswith("# Agent review and threat model coverage")
    assert "2 of 3" in out


@needs_git
def test_cli_compares_with_a_saved_run(estate: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    saved = tmp_path / "baseline.json"
    saved.write_text(review_coverage(estate).model_dump_json(), encoding="utf-8")

    assert main(["--review-coverage", "--markdown", "--review-coverage-previous", str(saved), str(estate)]) == 0

    assert "## Since the previous run" in capsys.readouterr().out


def test_cli_rejects_a_folder_with_no_repository(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--review-coverage", str(tmp_path)]) == 2

    assert "No git repository" in capsys.readouterr().err


@needs_git
def test_cli_rejects_an_unreadable_previous_run(estate: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    broken = tmp_path / "baseline.json"
    broken.write_text("{not json", encoding="utf-8")

    assert main(["--review-coverage", "--review-coverage-previous", str(broken), str(estate)]) == 2

    assert "previous run" in capsys.readouterr().err
