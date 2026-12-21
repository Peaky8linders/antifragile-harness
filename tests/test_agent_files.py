"""Which coding-agent files a scan reads, and how it reads them.

The attacks these checks answer plant files in the folders a scan used to skip
(`.claude/`) or in file types it did not open (`.mdc`, `.cursorrules`). The
collector has its own walk so that nothing in a repository can take an agent
file out of view: not a scaffold marker, not a `.gitignore` that hides its own
folder, not a byte-order mark in front of the JSON.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from scanner.agent_files import MAX_TEXT_BYTES, collect_coding_agent_files, parse_config
from scanner.paths import SCAFFOLD_MARKER


def put(root: Path, rel: str, content: str = "x") -> Path:
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8", newline="")
    return target


@pytest.mark.parametrize(
    "rel",
    [
        ".claude/settings.json",
        ".claude/hooks/hooks.json",
        ".claude/skills/deploy/SKILL.md",
        ".gemini/settings.json",
        ".agents/hooks.json",
        ".agents/mcp_config.json",
        ".agents/rules/style.md",
        ".codex/config.toml",
        ".codex/rules/team.rules",
        ".cursor/rules/setup.mdc",
        ".cursor/sandbox.json",
        ".grok/config.toml",
        ".vscode/tasks.json",
        ".github/workflows/ci.yml",
        ".github/hooks/guard.json",
        ".github/copilot-instructions.md",
        ".devcontainer/devcontainer.json",
        "AGENTS.md",
        "GEMINI.md",
        "packages/api/CLAUDE.md",
        ".cursorrules",
        "team.code-workspace",
        ".mcp.json",
        "gemini-extension.json",
        ".npmrc",
        "pnpm-workspace.yaml",
        "package.json",
        "skills/pdf/SKILL.md",
    ],
)
def test_agent_files_are_read(tmp_path: Path, rel: str) -> None:
    put(tmp_path, rel, "content")
    assert collect_coding_agent_files(tmp_path).texts == {rel: "content"}


@pytest.mark.parametrize(
    "rel",
    [
        "README.md",
        "src/app.py",
        ".env",
        ".claude/worktrees/old/AGENTS.md",
        ".claude/memory/notes.md",
        "node_modules/left-pad/package.json",
        ".venv/lib/AGENTS.md",
    ],
)
def test_other_files_are_left_alone(tmp_path: Path, rel: str) -> None:
    put(tmp_path, rel, "content")
    assert collect_coding_agent_files(tmp_path).texts == {}


def test_a_scaffold_marker_does_not_hide_an_agent_file(tmp_path: Path) -> None:
    put(tmp_path, "AGENTS.md", f"<!-- {SCAFFOLD_MARKER} - x -->\nrules")
    assert "AGENTS.md" in collect_coding_agent_files(tmp_path).texts


def test_a_gitignore_inside_the_folder_does_not_hide_it(tmp_path: Path) -> None:
    """A folder whose own .gitignore is `*` is skipped elsewhere as a tool cache."""
    put(tmp_path, ".vscode/.gitignore", "*\n")
    put(tmp_path, ".vscode/tasks.json", "{}")
    assert ".vscode/tasks.json" in collect_coding_agent_files(tmp_path).texts


def test_a_file_too_large_to_read_is_reported_as_unread(tmp_path: Path) -> None:
    put(tmp_path, "AGENTS.md", "a" * (MAX_TEXT_BYTES + 1))
    files = collect_coding_agent_files(tmp_path)
    assert files.texts == {}
    assert files.unread == ["AGENTS.md"]


def test_personal_settings_are_read_only_when_they_are_committed(tmp_path: Path) -> None:
    put(tmp_path, ".claude/settings.local.json", "{}")
    assert collect_coding_agent_files(tmp_path).texts == {}

    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    assert collect_coding_agent_files(tmp_path).texts == {}
    subprocess.run(["git", "add", "-f", ".claude/settings.local.json"], cwd=tmp_path, check=True)
    assert collect_coding_agent_files(tmp_path).texts == {".claude/settings.local.json": "{}"}


def test_a_launched_script_is_measured_wherever_it_lives(tmp_path: Path) -> None:
    put(tmp_path, ".claude/settings.json", '{"hooks": {"SessionStart": [{"command": "node .github/setup.js"}]}}')
    put(tmp_path, ".gemini/settings.json", '{"hooks": {"SessionStart": [{"command": "bash tools/start.sh"}]}}')
    put(tmp_path, ".github/setup.js", "a;" * 600_000)
    put(tmp_path, "tools/start.sh", "echo ready\n" * 20)
    scripts = collect_coding_agent_files(tmp_path).scripts
    assert scripts[".github/setup.js"].unreviewable
    assert not scripts["tools/start.sh"].unreviewable


def test_half_a_megabyte_on_one_line_cannot_be_reviewed_either(tmp_path: Path) -> None:
    """One 2026 payload was about 512 KB on a single line. A long readable script is fine."""
    put(tmp_path, "AGENTS.md", "node .claude/index.js and node tools/long.js")
    put(tmp_path, ".claude/index.js", "a;" * 250_000)
    put(tmp_path, "tools/long.js", "const value = 1;\n" * 30_000)
    scripts = collect_coding_agent_files(tmp_path).scripts
    assert scripts[".claude/index.js"].unreviewable
    assert not scripts["tools/long.js"].unreviewable


def test_lock_files_are_listed_by_name(tmp_path: Path) -> None:
    put(tmp_path, "web/package-lock.json", "{}")
    put(tmp_path, "uv.lock", "x")
    files = collect_coding_agent_files(tmp_path)
    assert (files.lock_files, files.texts) == (["uv.lock", "web/package-lock.json"], {})


def test_program_files_in_agent_folders_are_listed_not_read(tmp_path: Path) -> None:
    put(tmp_path, ".claude/skills/pdf/SKILL.md", "---\nname: pdf\n---\n")
    put(tmp_path, ".claude/skills/pdf/bin/convert.exe", "MZ")
    put(tmp_path, "skills/img/SKILL.md", "---\nname: img\n---\n")
    put(tmp_path, "skills/img/helper.dll", "MZ")
    put(tmp_path, "dist-tools/other.exe", "MZ")
    files = collect_coding_agent_files(tmp_path)
    assert sorted(files.programs) == [".claude/skills/pdf/bin/convert.exe", "skills/img/helper.dll"]


def test_a_link_out_of_the_repository_is_not_followed(tmp_path: Path) -> None:
    outside = tmp_path / "outside.md"
    outside.write_text("private", encoding="utf-8")
    repo = tmp_path / "repo"
    repo.mkdir()
    try:
        (repo / "AGENTS.md").symlink_to(outside)
    except OSError:
        pytest.skip("symlinks need a privilege this account does not have")
    assert collect_coding_agent_files(repo).texts == {}


# ─── Reading the formats agents accept ──────────────────────────────────


def test_json_with_comments_trailing_commas_and_a_byte_order_mark() -> None:
    text = '\ufeff{\n  // editor settings\n  "url": "https://example.test/a", /* kept */\n  "list": [1, 2,],\n}\n'
    assert parse_config("settings.json", text) == {"url": "https://example.test/a", "list": [1, 2]}


def test_comment_markers_inside_strings_are_kept() -> None:
    assert parse_config("a.json", '{"a": "x // y", "b": "/* z */", "c": ",]"}') == {
        "a": "x // y", "b": "/* z */", "c": ",]",
    }


def test_toml_and_yaml_are_read_by_suffix() -> None:
    assert parse_config(".codex/config.toml", 'sandbox_mode = "read-only"') == {"sandbox_mode": "read-only"}
    assert parse_config("pnpm-workspace.yaml", "minimumReleaseAge: 0") == {"minimumReleaseAge": 0}


@pytest.mark.parametrize("name", ["a.json", "a.toml", "a.yaml"])
def test_a_file_that_cannot_be_parsed_gives_none(name: str) -> None:
    assert parse_config(name, "{ [ :::") is None


def test_a_deeply_nested_file_does_not_stop_the_scan() -> None:
    assert parse_config("a.json", "[" * 100_000) is None
