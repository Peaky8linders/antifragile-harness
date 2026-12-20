"""The reusable GitHub Action (``action.yml`` at the repository root).

Why these tests exist:

* **An action runs inside someone else's pipeline.** A value a caller passes
  must reach the shell as an environment variable, never be pasted into the
  script text, or a crafted input becomes a command. Third-party actions it
  calls are pinned to a commit, because a moved tag would run new code in every
  caller's build.
* **It must start the engine the way the plugin does**, with the certificate
  option current uv accepts, or it breaks for the same reason the plugin did.
* **It reports; it does not gate.** Failing a build on findings is a licensed
  feature of the command line, so the action never passes that option.
* **CI runs it for real**, so a broken action is caught here and not by a caller.
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
ACTION = ROOT / "action.yml"


def _action() -> dict:
    data = yaml.safe_load(ACTION.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def _steps() -> list[dict]:
    return _action()["runs"]["steps"]


def test_action_is_a_composite_action_with_documented_inputs() -> None:
    action = _action()

    assert action["runs"]["using"] == "composite"
    assert action["name"] and action["description"]
    assert set(action["inputs"]) == {"path", "report", "sarif-file", "review-coverage"}
    for name, spec in action["inputs"].items():
        assert spec.get("description"), f"input {name} has no description"
        assert "default" in spec, f"input {name} has no default"
    assert "sarif-file" in action["outputs"]


def test_called_actions_are_pinned_to_a_commit() -> None:
    used = [step["uses"] for step in _steps() if "uses" in step]

    assert used, "the action sets up uv through another action"
    for reference in used:
        assert re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", reference), f"not pinned to a commit: {reference}"


def test_no_caller_value_is_pasted_into_a_script() -> None:
    scripts = [step["run"] for step in _steps() if "run" in step]

    assert scripts
    for script in scripts:
        assert "${{" not in script, "pass values through env, not into the script text"


def test_every_script_step_names_its_shell() -> None:
    for step in _steps():
        if "run" in step:
            assert step.get("shell") == "bash"


def test_engine_is_started_like_the_plugin_and_never_gated() -> None:
    script = "\n".join(step.get("run", "") for step in _steps())

    assert 'uvx --system-certs --python ">=3.14" --from "$ACTION_PATH" antifragile-scan' in script
    assert "--gate" not in script
    assert "GITHUB_STEP_SUMMARY" in script
    assert "GITHUB_OUTPUT" in script


def test_ci_runs_the_action_from_this_checkout() -> None:
    ci = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))

    uses = [step.get("uses") for job in ci["jobs"].values() for step in job.get("steps", [])]
    assert "./" in uses


def test_readme_shows_how_to_call_it() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")

    assert "uses: Peaky8linders/antifragile-harness@" in readme
