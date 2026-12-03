"""Path rules shared by the scanner's file walkers.

Exclusions apply to components **below the scan root**, never to its ancestors.
A project that happens to live under `.hidden/`, `build/`, `.venv/` or a Claude
worktree is still the project the user asked to scan; matching absolute parts
used to disqualify every file in it and produce an empty, zero-file report.

Three kinds of file are never evidence, whatever they contain:

* **Excluded directories** (:data:`EXCLUDED_PATH_PARTS`) — dependencies, caches,
  build output, agent workspaces.
* **Tool-managed directories** (:func:`is_tool_managed_dir`) — a cache, a
  virtual environment or a downloaded toolchain under any name, recognised by
  the marker file its tool leaves behind.
* **The engine's own reports** (:func:`is_engine_output`) — a saved baseline, a
  sealed dossier or a SARIF export lists gap titles such as "No rate limiting",
  and reading it back as project content turned those titles into evidence: a
  two-file project went from 8.7% to 24.3% just by saving a baseline.
* **Unfinished scaffolds** (:func:`is_unfinished_scaffold`) — starter files the
  fix loop wrote and nobody has completed yet. They are listed in the scan
  result but analysed only once their marker line is removed.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterable, Iterator
from pathlib import Path, PurePath

# Directory names never descended into. Matched against individual path parts
# (not substrings) so `dist` doesn't exclude `distributed.py` and `.git`
# doesn't exclude `.gitignore`. Includes agent-workspace dirs (`.claude`,
# `.freebuff`, `worktrees`) — a stale worktree holds a *copy* of the repo and
# would otherwise double-count every finding against deleted code.
EXCLUDED_PATH_PARTS = frozenset({
    "__pycache__", "node_modules", ".git", ".venv", "venv", ".tox",
    ".pytest_cache", ".mypy_cache", ".ruff_cache", "dist", "build",
    ".claude", ".freebuff", ".worktrees", "worktrees",
    # Generated framework / bundler output. Scanning it re-reports the app's
    # own code as minified copies (one real repo produced agent and OAuth
    # findings from `dashboard/.next/`) and adds thousands of files.
    ".next", ".nuxt", ".svelte-kit", ".turbo", ".vercel", ".netlify",
    ".parcel-cache", ".angular", ".docusaurus", ".expo", "storybook-static",
    "coverage", "htmlcov", ".nyc_output", "site-packages",
    # Package caches and toolchains kept inside the checkout. One real repo
    # held 51,800 text files (661 MB) in `.uv-cache/` and `.uv-python/` next
    # to 2,600 files of its own, and all of it was read into memory.
    ".uv-cache", ".uv-python", ".cache", ".npm", ".pnpm-store", ".yarn",
    ".gradle", ".nox", ".eggs", "__pypackages__", ".pixi", ".direnv",
    ".terraform", ".ipynb_checkpoints", ".hypothesis", "bower_components",
    # The engine's own working folder (fix receipts, backups).
    ".antifragile-harness",
})


def is_excluded(relative_path: PurePath | Path | str) -> bool:
    """True when any component *below the scan root* is an excluded directory.

    Always pass a path relative to the scan root: an absolute path would also
    match an ancestor (e.g. a checkout under `.freebuff/`) and silently exclude
    the entire project.
    """
    return bool(EXCLUDED_PATH_PARTS & set(PurePath(relative_path).parts))


# Marker files a tool leaves in a directory it owns.
_CACHE_TAG = "CACHEDIR.TAG"
_CACHE_TAG_SIGNATURE = b"Signature: 8a477f597d28d172789f06886806bc55"
_VENV_MARKER = "pyvenv.cfg"
_IGNORE_ALL_PATTERNS = frozenset({"*", "/*", "**"})
_IGNORE_KEEPERS = frozenset({"!.gitignore", "!.gitkeep"})
_MARKER_READ_BYTES = 4096


def _read_head(path: Path) -> bytes:
    try:
        with path.open("rb") as handle:
            return handle.read(_MARKER_READ_BYTES)
    except OSError:
        return b""


def _ignores_everything(gitignore: Path) -> bool:
    """True when a directory's own ``.gitignore`` keeps all of its content out of git."""
    lines = {
        line.strip()
        for line in _read_head(gitignore).decode("utf-8", errors="replace").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    }
    return bool(lines & _IGNORE_ALL_PATTERNS) and lines <= (_IGNORE_ALL_PATTERNS | _IGNORE_KEEPERS)


def is_tool_managed_dir(directory: Path, filenames: Iterable[str]) -> bool:
    """True for a cache, virtual environment or toolchain, whatever it is called.

    A name list cannot keep up with every tool, and users rename these folders
    (`env/`, `.venv-3.14/`, `uv-cache/`). The tools mark them instead:

    * ``CACHEDIR.TAG`` with the standard signature (uv, cargo, pytest, Borg);
    * ``pyvenv.cfg`` (every Python virtual environment);
    * a ``.gitignore`` that ignores the whole directory (uv, virtualenv, ruff,
      mypy and pytest write one; people use it for upload and log folders).

    None of it is the project's own source, so none of it is evidence.
    """
    names = set(filenames)
    if _VENV_MARKER in names:
        return True
    if _CACHE_TAG in names and _read_head(directory / _CACHE_TAG).startswith(_CACHE_TAG_SIGNATURE):
        return True
    return ".gitignore" in names and _ignores_everything(directory / ".gitignore")


def walk_project_files(root: Path) -> Iterator[Path]:
    """Yield regular files under ``root``, never descending into excluded dirs.

    Tool-managed directories (:func:`is_tool_managed_dir`) are skipped too,
    except the root itself: a folder the user asked to scan is always scanned.

    ``Path.rglob("*")`` enumerated every file inside ``.venv/``, ``.git/`` and
    caches before ``is_excluded`` threw them away — tens of thousands of stat
    calls on a typical Python checkout. ``os.walk`` lets us prune those
    directories in place. Symlinked directories are not followed, and a
    symlinked *file* is yielded only when it resolves inside ``root``: a
    `notes.txt -> ~/.aws/credentials` link in an untrusted checkout must not
    pull outside content into a scan. Traversal order is sorted so scans stay
    deterministic across platforms.
    """
    try:
        root_resolved = root.resolve()
    except OSError:
        root_resolved = root
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        current = Path(dirpath)
        rel_dir = current.relative_to(root)
        if rel_dir.parts and is_tool_managed_dir(current, filenames):
            dirnames[:] = []
            continue
        dirnames[:] = sorted(d for d in dirnames if not is_excluded(rel_dir / d))
        for name in sorted(filenames):
            candidate = current / name
            if candidate.is_symlink():
                try:
                    if not candidate.resolve().is_relative_to(root_resolved):
                        continue
                except OSError:
                    continue
            if candidate.is_file():
                yield candidate


# ─── The engine's own reports ───────────────────────────────────────────────

# Default file names of everything the CLI and the MCP tools write.
ENGINE_OUTPUT_NAMES = frozenset({
    ".eu-ai-act-baseline.json",
    ".antifragile-baseline.json",
    "compliance-dossier.json",
    "eu-ai-act.sarif.json",
    "context-graph.html",
})
_REPORT_SUFFIXES = (".json", ".sarif")


def is_engine_output(name: str, content: str | None = None) -> bool:
    """True for a report this engine (or another scanner) wrote, not project source.

    Recognised by its default file name and, for JSON under any name, by its
    shape: a sealed dossier, a baseline snapshot, or a SARIF document (ours or
    one exported by Semgrep, CodeQL and the like — a findings report is never
    evidence about the project's own controls).
    """
    low = name.lower()
    if low in ENGINE_OUTPUT_NAMES or low.endswith((".sarif", ".sarif.json")):
        return True
    if content is None or not low.endswith(_REPORT_SUFFIXES):
        return False
    head = content[:4000]
    if '"dossier_integrity_hash"' in content and '"dossier_id"' in head:
        return True
    if '"schema_version"' in head and '"overall_score"' in head and '"dimension_scores"' in content:
        return True
    return '"runs"' in head and '"version": "2.1.0"' in head


# ─── Unfinished scaffolds ────────────────────────────────────────────────────

SCAFFOLD_MARKER = "antifragile-harness:scaffold"
PLACEHOLDER_PREFIX = "<FILL IN:"

# The marker counts only as a comment near the top of a file, so a document or
# a source file that merely *mentions* the convention is still scanned.
_SCAFFOLD_HEAD_CHARS = 2000
_SCAFFOLD_LINE_RE = re.compile(
    r"^[ \t]*(?:#|//|<!--|;)[ \t]*" + re.escape(SCAFFOLD_MARKER) + r"\b", re.MULTILINE
)
# A whole line that is nothing but a placeholder, as the generated templates
# write them. `<FILL IN: ...>` quoted inside a sentence or a table is a mention.
_PLACEHOLDER_LINE_RE = re.compile(r"^[ \t]*<FILL IN:[^>\n]*>[ \t]*$", re.MULTILINE)
_TEMPLATE_SUFFIXES = (".md", ".mdx", ".rst", ".txt", ".adoc")


def scaffold_marker_line(comment_prefix: str, hint: str) -> str:
    """The marker line a generated starter file begins with."""
    closing = " -->" if comment_prefix == "<!--" else ""
    return f"{comment_prefix} {SCAFFOLD_MARKER} - {hint}{closing}\n"


def is_unfinished_scaffold(relative_path: str, content: str) -> bool:
    """True for a generated starter file that has not been completed yet.

    Either the file still starts with its ``antifragile-harness:scaffold``
    marker comment, or it is a document that still has ``<FILL IN: ...>``
    placeholder lines. Such a file is no evidence of anything: counting it let
    the fix loop close a gap by writing a file nobody had wired in.
    """
    if _SCAFFOLD_LINE_RE.search(content[:_SCAFFOLD_HEAD_CHARS]):
        return True
    return relative_path.lower().endswith(_TEMPLATE_SUFFIXES) and bool(
        _PLACEHOLDER_LINE_RE.search(content)
    )
