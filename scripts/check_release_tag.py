"""Refuse to build a release whose tag differs from the package version.

PyPI never lets a version be uploaded twice. A release tagged ``v1.2.4`` that
builds ``1.2.3`` would publish the wrong files under a number that can then
never be corrected, so the publish workflow runs this before it builds.

Reads the ref from the variables GitHub Actions sets (``GITHUB_REF_TYPE`` and
``GITHUB_REF_NAME``), never from command text.

    python scripts/check_release_tag.py [pyproject.toml]
"""

from __future__ import annotations

import os
import sys
import tomllib
from pathlib import Path


def package_version(pyproject: Path) -> str:
    with pyproject.open("rb") as handle:
        return str(tomllib.load(handle)["project"]["version"])


def problem(ref_type: str, ref_name: str, pyproject: Path) -> str | None:
    """Why this ref must not be published, or None when it may."""
    version = package_version(pyproject)
    if ref_type != "tag":
        return f"publishing needs a tag, and this run is on the {ref_type or 'unknown'} {ref_name!r}"
    if ref_name != f"v{version}":
        return f"the tag is {ref_name!r} and the package version is {version}; they must match as v{version}"
    return None


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    pyproject = Path(args[0]) if args else Path("pyproject.toml")
    message = problem(os.environ.get("GITHUB_REF_TYPE", ""), os.environ.get("GITHUB_REF_NAME", ""), pyproject)
    if message is not None:
        print(f"Not publishing: {message}.", file=sys.stderr)
        return 1
    print(f"Tag and package version agree: {package_version(pyproject)}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
