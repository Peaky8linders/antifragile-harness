"""This repository's own GitHub Actions workflows.

Each workflow must parse and state its token permissions explicitly (the
default token is broad), CI must keep gating pushes and pull requests to main
with lint, type checks and tests, and only publish.yml may upload the engine
to PyPI. It does so for a published release, through PyPI's trusted publishing,
so no upload token is stored anywhere. Until the first upload there is still no
PyPI package, and the docs must not point at one (see tests/test_docs_install.py).
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
import yaml

WORKFLOWS = Path(__file__).resolve().parent.parent / ".github" / "workflows"
_FILES = sorted(WORKFLOWS.glob("*.yml")) + sorted(WORKFLOWS.glob("*.yaml"))


def _load(path: Path) -> dict:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(data, dict), f"{path.name} is not a YAML mapping"
    return data


def _triggers(workflow: dict) -> dict:
    # PyYAML reads the bare key `on` as the boolean True.
    on = workflow.get("on", workflow.get(True))
    return on if isinstance(on, dict) else {name: None for name in (on if isinstance(on, list) else [on])}


def test_workflows_exist() -> None:
    assert _FILES, "no workflows found; the glob or the folder moved"


@pytest.mark.parametrize("path", _FILES, ids=lambda p: p.name)
def test_workflow_parses_and_declares_permissions(path: Path) -> None:
    workflow = _load(path)
    assert workflow.get("jobs"), f"{path.name} has no jobs"
    assert "permissions" in workflow, f"{path.name} must declare top-level token permissions"


def test_ci_gates_main_with_lint_types_and_tests() -> None:
    ci = _load(WORKFLOWS / "ci.yml")
    triggers = _triggers(ci)
    for event in ("push", "pull_request"):
        assert event in triggers, f"CI no longer runs on {event}"
        assert "main" in (triggers[event] or {}).get("branches", []), f"CI {event} must cover main"
    runs = "\n".join(
        str(step.get("run", "")) for job in ci["jobs"].values() for step in job.get("steps", [])
    )
    for command in ("ruff check", "mypy", "pytest"):
        assert command in runs, f"CI no longer runs {command}"


def test_ci_tests_every_listed_python_and_the_plugin_floor() -> None:
    """CI tests each Python the package lists, from requires-python to the latest release,
    including the minimum the plugin asks uv for."""
    root = WORKFLOWS.parent.parent
    pyproject = (root / "pyproject.toml").read_text(encoding="utf-8")
    listed = set(re.findall(r'"Programming Language :: Python :: (3\.\d+)"', pyproject))
    floor = re.search(r'requires-python = ">=(3\.\d+)"', pyproject)
    assert floor is not None
    matrix = {str(v) for v in _load(WORKFLOWS / "ci.yml")["jobs"]["test"]["strategy"]["matrix"]["python-version"]}
    assert listed == matrix, "classifiers and the CI matrix list different Pythons"
    assert floor.group(1) in matrix, "CI must test the requires-python minimum"

    manifest = json.loads((root / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
    args = manifest["mcpServers"][manifest["name"]]["args"]
    plugin_floor = args[args.index("--python") + 1].removeprefix(">=")
    assert plugin_floor in matrix, "CI must test the Python the plugin asks uv for"


def test_ci_starts_the_plugin_mcp_server_on_every_os() -> None:
    """The plugin's uvx-started server is checked on each OS with a cold uv cache."""
    job = _load(WORKFLOWS / "ci.yml")["jobs"]["plugin-mcp"]
    assert set(job["strategy"]["matrix"]["os"]) == {"ubuntu-latest", "macos-latest", "windows-latest"}
    steps = job["steps"]
    setup_uv = next(step for step in steps if str(step.get("uses", "")).startswith("astral-sh/setup-uv@"))
    assert setup_uv.get("with", {}).get("enable-cache") is False, "a warm cache would hide first-start time"
    assert any("scripts/check_plugin_mcp.py" in str(step.get("run", "")) for step in steps)


_PUBLISH_MARKERS = ("pypa/gh-action-pypi-publish", "twine upload", "uv publish")
_PUBLISHER = "publish.yml"


@pytest.mark.parametrize("path", [p for p in _FILES if p.name != _PUBLISHER], ids=lambda p: p.name)
def test_only_the_release_workflow_publishes_to_pypi(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    for marker in _PUBLISH_MARKERS:
        assert marker not in text, f"{path.name} publishes to PyPI ({marker}); only {_PUBLISHER} may"


def test_publishing_starts_from_a_release_or_by_hand_only() -> None:
    """A push or a pull request must never be able to start an upload."""
    triggers = _triggers(_load(WORKFLOWS / _PUBLISHER))
    assert set(triggers) == {"release", "workflow_dispatch"}
    assert triggers["release"] == {"types": ["published"]}


def test_publishing_stores_no_token_and_grants_the_identity_to_one_job() -> None:
    """Trusted publishing: PyPI accepts the job's short-lived identity, so there is no
    stored upload token to leak. Only the job that uploads may ask for that identity."""
    path = WORKFLOWS / _PUBLISHER
    text = path.read_text(encoding="utf-8")
    assert "secrets." not in text, "the publish workflow must not read a stored secret"
    assert "password:" not in text, "the publish workflow must not pass an upload token"

    workflow = _load(path)
    assert workflow["permissions"] == {"contents": "read"}
    with_identity = [
        name for name, job in workflow["jobs"].items() if (job.get("permissions") or {}).get("id-token") == "write"
    ]
    assert with_identity == ["publish"]
    publish = workflow["jobs"]["publish"]
    assert publish["permissions"] == {"id-token": "write"}
    assert publish["environment"]["name"] == "pypi"
    assert "build" in publish["needs"], "the upload must use the files the build job checked"


def test_publishing_runs_only_actions_fixed_to_a_commit() -> None:
    """A moved tag on any action here could swap the files that reach PyPI."""
    workflow = _load(WORKFLOWS / _PUBLISHER)
    uses = [str(step["uses"]) for job in workflow["jobs"].values() for step in job["steps"] if "uses" in step]
    assert any(u.startswith("pypa/gh-action-pypi-publish@") for u in uses)
    for reference in uses:
        assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", reference), f"{reference} is not fixed to a commit"


def test_publishing_never_puts_event_text_into_a_shell_command() -> None:
    """A release name or tag is text a person typed; it reaches the shell through
    environment variables only."""
    workflow = _load(WORKFLOWS / _PUBLISHER)
    for job in workflow["jobs"].values():
        for step in job["steps"]:
            assert "${{" not in str(step.get("run", "")), f"step {step.get('name')!r} interpolates into a command"


def test_the_build_refuses_a_tag_that_differs_from_the_package_version() -> None:
    """A version can never be uploaded twice, so a release tagged v1.2.3 must build 1.2.3."""
    build = _load(WORKFLOWS / _PUBLISHER)["jobs"]["build"]
    runs = "\n".join(str(step.get("run", "")) for step in build["steps"])
    assert "scripts/check_release_tag.py" in runs
    assert "uv build" in runs
    assert "twine check" in runs
