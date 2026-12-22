"""The release tag check that runs before anything is uploaded to PyPI.

PyPI never lets a version be uploaded twice, so a release whose tag and package
version differ would burn a version number for good. The check refuses it.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
_SPEC = importlib.util.spec_from_file_location("check_release_tag", ROOT / "scripts" / "check_release_tag.py")
assert _SPEC is not None and _SPEC.loader is not None
check_release_tag = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(check_release_tag)


def _pyproject(tmp_path: Path, version: str) -> Path:
    path = tmp_path / "pyproject.toml"
    path.write_text(f'[project]\nname = "x"\nversion = "{version}"\n', encoding="utf-8")
    return path


def test_a_tag_that_names_the_package_version_passes(tmp_path: Path) -> None:
    assert check_release_tag.problem("tag", "v1.2.3", _pyproject(tmp_path, "1.2.3")) is None


def test_a_tag_for_another_version_is_refused(tmp_path: Path) -> None:
    message = check_release_tag.problem("tag", "v1.2.4", _pyproject(tmp_path, "1.2.3"))
    assert message is not None and "1.2.3" in message and "v1.2.4" in message


def test_a_branch_is_refused_even_when_its_name_looks_like_the_version(tmp_path: Path) -> None:
    """A branch moves; only a tag names one fixed commit."""
    assert check_release_tag.problem("branch", "v1.2.3", _pyproject(tmp_path, "1.2.3")) is not None


def test_a_tag_without_the_v_prefix_is_refused(tmp_path: Path) -> None:
    assert check_release_tag.problem("tag", "1.2.3", _pyproject(tmp_path, "1.2.3")) is not None


def test_this_repository_is_tagged_the_way_the_check_expects() -> None:
    """The check reads the same file the build reads."""
    version = check_release_tag.package_version(ROOT / "pyproject.toml")
    assert check_release_tag.problem("tag", f"v{version}", ROOT / "pyproject.toml") is None


def test_the_command_exits_non_zero_on_a_mismatch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GITHUB_REF_TYPE", "tag")
    monkeypatch.setenv("GITHUB_REF_NAME", "v9.9.9")
    assert check_release_tag.main([str(_pyproject(tmp_path, "1.2.3"))]) == 1
    monkeypatch.setenv("GITHUB_REF_NAME", "v1.2.3")
    assert check_release_tag.main([str(_pyproject(tmp_path, "1.2.3"))]) == 0
