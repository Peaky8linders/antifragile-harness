"""The files that steer a coding agent, read from one checkout.

One list for every agent (Claude Code, Gemini CLI, Antigravity, Codex, Cursor /
Grok Build, GitHub Copilot, VS Code, Windsurf), because an attack rarely picks
one: the worms of 2026 planted the same start-up command in four of these
folders at once.

This is a walk of its own rather than a filter over the project scan. The
project scan skips `.claude/`, unfinished scaffolds and folders whose own
`.gitignore` is `*`, which is right for evidence about the product and wrong
here: each of those would let a planted file opt out of the check.

Offline and read-only. Nothing found here is ever executed.
"""

from __future__ import annotations

import itertools
import json
import os
import re
import shutil
import subprocess
import tomllib
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field

from scanner.paths import is_excluded, is_tool_managed_dir

MAX_TEXT_BYTES = 512 * 1024
# A start-up script nobody can read in review. Planted ones were 4 to 7 MB, and
# one was about 512 KB on a single line.
_BIG_SCRIPT_BYTES = 1024 * 1024
_PACKED_SCRIPT_BYTES = 100 * 1024
_PACKED_CHARS_PER_LINE = 1000
_GIT_TIMEOUT_SECONDS = 20.0

# Folders an agent or editor reads its settings from, at any depth.
AGENT_DIRS = frozenset({
    ".claude", ".gemini", ".agents", ".agent", ".codex", ".cursor", ".grok",
    ".vscode", ".github", ".devcontainer", ".windsurf", ".kiro", ".qwen",
    # Antigravity also reads these spellings of `.agents`.
    "_agents", "_agent",
})
# Working folders inside them: copies of the repository, history, caches.
_AGENT_STATE_DIRS = frozenset({
    "worktrees", "state", "memory", "projects", "todos", "cache", "node_modules", "__pycache__",
})
_CONFIG_SUFFIXES = (".json", ".jsonc", ".toml", ".yaml", ".yml", ".md", ".mdc", ".txt", ".rules")

# Read wherever they sit, because the agent reads the one nearest the code.
INSTRUCTION_NAMES = frozenset({
    "agents.md", "agents.override.md", "agent.md", "claude.md", "claude.local.md", "gemini.md",
    ".cursorrules", ".windsurfrules", ".clinerules", "skill.md",
})
_OTHER_NAMES = frozenset({
    ".mcp.json", "mcp.json", "mcp_config.json", "gemini-extension.json",
    # Package manager settings: where a waiting period is set or switched off.
    ".npmrc", ".yarnrc.yml", "pnpm-workspace.yaml", "bunfig.toml", "package.json", "uv.toml", "pyproject.toml",
    "action.yml", "action.yaml",
})
_LOCK_NAMES = frozenset({
    "package-lock.json", "npm-shrinkwrap.json", "bun.lock", "bun.lockb", "pnpm-lock.yaml", "yarn.lock", "uv.lock", "actions.lock",
})
_WORKSPACE_SUFFIX = ".code-workspace"
_PERSONAL_SETTINGS = "settings.local.json"

_PROGRAM_SUFFIXES = (".exe", ".dll", ".scr", ".msi", ".com", ".lnk", ".hta", ".vbs", ".jar", ".dylib", ".so")
_VARIABLE_RE = re.compile(r"\$\{[^}\n]{1,80}\}|\$\w+|%\w+%")
# Bounded, and no match starts inside a run of path characters: a file of
# 400,000 `@` signs took hours with an unbounded span.
_SCRIPT_REF_RE = re.compile(
    r"(?<![\w@./\\-])((?:\.{0,2}[/\\])?[\w@.-]{1,120}(?:[/\\]{1,3}[\w@.-]{1,120}){0,24}"
    r"\.(?:[cm]?js|[cm]?ts|py|sh|bash|ps1|rb|php|cmd|bat))\b"
)


class ScriptFacts(BaseModel):
    """What can be said about a script without running or quoting it."""

    size: int
    # Too large, or too densely packed, for a person to have read it.
    unreviewable: bool = False


class CodingAgentFiles(BaseModel):
    """Everything in a checkout that steers a coding agent. Paths are repository-relative."""

    texts: dict[str, str] = Field(default_factory=dict)
    # Scripts named in those files, measured but not kept.
    scripts: dict[str, ScriptFacts] = Field(default_factory=dict)
    # Compiled programs and installers inside an agent or skill folder: path -> size.
    programs: dict[str, int] = Field(default_factory=dict)
    # Lock files, by name only: which package managers the project uses.
    lock_files: list[str] = Field(default_factory=list)
    # Files that should have been read but were too large or unreadable.
    unread: list[str] = Field(default_factory=list)


# ─── Walking ────────────────────────────────────────────────────────────


def _agent_dir(parts: tuple[str, ...]) -> str:
    """The innermost agent folder in a relative directory path, or ``""``."""
    return next((p.lower() for p in reversed(parts) if p.lower() in AGENT_DIRS), "")


def _walk(root: Path) -> Iterator[tuple[tuple[str, ...], Path, list[str]]]:
    """(relative directory parts, directory, file names), agent folders included."""
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        current = Path(dirpath)
        parts = current.relative_to(root).parts
        if _agent_dir(parts):
            dirnames[:] = sorted(d for d in dirnames if d.lower() not in _AGENT_STATE_DIRS)
        else:
            if parts and is_tool_managed_dir(current, filenames):
                dirnames[:] = []
                continue
            dirnames[:] = sorted(d for d in dirnames if d.lower() in AGENT_DIRS or not is_excluded(d))
        yield parts, current, sorted(filenames)


def is_agent_text(relative_path: str) -> bool:
    """True for a file whose text this module reads (personal settings aside)."""
    *folders, name = relative_path.lower().split("/")
    if name in INSTRUCTION_NAMES or name in _OTHER_NAMES or name.endswith(_WORKSPACE_SUFFIX):
        return True
    return bool(_agent_dir(tuple(folders))) and name.endswith(_CONFIG_SUFFIXES)


def walk_agent_files(root: Path) -> Iterator[Path]:
    """Every file that can change what :func:`collect_coding_agent_files` finds. For change detection."""
    for parts, directory, names in _walk(root):
        inside = bool(_agent_dir(parts))
        for name in names:
            if inside or name.lower() in _LOCK_NAMES or is_agent_text("/".join((*parts, name))):
                yield directory / name


def _inside(path: Path, root: Path) -> bool:
    if not path.is_symlink():
        return True
    try:
        return path.resolve().is_relative_to(root)
    except OSError:
        return False


def _is_committed(root: Path, relative_path: str) -> bool:
    """True when git tracks the file. False outside a repository or without git."""
    git = shutil.which("git")
    if git is None:
        return False
    try:
        # Resolved executable, fixed arguments, no shell; read-only.
        proc = subprocess.run(
            [git, "ls-files", "--error-unmatch", "--", relative_path],
            cwd=root, capture_output=True, timeout=_GIT_TIMEOUT_SECONDS, check=False,
            env={**os.environ, "GIT_OPTIONAL_LOCKS": "0"},
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return proc.returncode == 0


def collect_coding_agent_files(root: Path | str) -> CodingAgentFiles:
    """Read every agent file in a checkout, and measure the scripts they name."""
    root_path = Path(root).resolve()
    found = CodingAgentFiles()
    skill_dirs: list[str] = []
    programs: dict[str, int] = {}

    for parts, directory, names in _walk(root_path):
        if any(name.lower() == "skill.md" for name in names):
            skill_dirs.append("/".join(parts))
        for name in names:
            rel = "/".join((*parts, name))
            path = directory / name
            if name.lower() in _LOCK_NAMES:
                found.lock_files.append(rel)
                continue
            is_text = is_agent_text(rel)
            if not is_text and not name.lower().endswith(_PROGRAM_SUFFIXES):
                continue
            if not _inside(path, root_path):
                continue
            try:
                size = path.stat().st_size
            except OSError:
                continue
            if not is_text:
                programs[rel] = size
                continue
            if name.lower() == _PERSONAL_SETTINGS and not _is_committed(root_path, rel):
                continue
            if size > MAX_TEXT_BYTES:
                found.unread.append(rel)
                continue
            try:
                found.texts[rel] = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                found.unread.append(rel)

    found.lock_files.sort()
    found.programs = {
        rel: size
        for rel, size in programs.items()
        if _agent_dir(tuple(rel.split("/")[:-1])) or any(d and rel.startswith(d + "/") for d in skill_dirs)
    }
    for rel, text in found.texts.items():
        if rel.lower().endswith((".md", ".json", ".jsonc", ".toml", ".mdc", _WORKSPACE_SUFFIX)):
            _measure_named_scripts(root_path, rel, text, found.scripts)
    return found


def _measure_named_scripts(root: Path, rel: str, text: str, scripts: dict[str, ScriptFacts]) -> None:
    for target in script_references(text):
        if target in scripts:
            continue
        try:
            path = (root / target).resolve()
            if path.is_relative_to(root) and path.is_file():
                scripts[target] = _measure(path)
        except (OSError, ValueError):
            continue


def _measure(path: Path) -> ScriptFacts:
    size = path.stat().st_size
    if size > _BIG_SCRIPT_BYTES:
        return ScriptFacts(size=size, unreviewable=True)
    if size <= _PACKED_SCRIPT_BYTES:
        return ScriptFacts(size=size)
    lines = path.read_bytes().count(b"\n") + 1
    return ScriptFacts(size=size, unreviewable=size / lines > _PACKED_CHARS_PER_LINE)


def script_references(text: str) -> list[str]:
    """Repository paths of the scripts a command or document names, in order, each once.

    ``"$CLAUDE_PROJECT_DIR"/.github\\setup.js`` and ``./.github/setup.js`` both
    come back as ``.github/setup.js``: a variable in front of a path is always
    some spelling of the project folder.
    """
    found: dict[str, None] = {}
    for match in _SCRIPT_REF_RE.finditer(_VARIABLE_RE.sub("", text)):
        target = re.sub(r"[/\\]+", "/", match.group(1))
        while target.startswith("./"):
            target = target[2:]
        found[target.lstrip("/")] = None
    return list(found)


# ─── Formats ────────────────────────────────────────────────────────────


def _plain_json(text: str) -> str:
    """JSON with ``//`` and ``/* */`` comments and trailing commas removed.

    Editors and agents accept both, so a planted `tasks.json` with one comment
    in it must not read as "could not be parsed, nothing to report".
    """
    out: list[str] = []
    index, length = 0, len(text)
    while index < length:
        char = text[index]
        if char == '"':
            end = index + 1
            while end < length and text[end] != '"':
                end += 2 if text[end] == "\\" else 1
            out.append(text[index:end + 1])
            index = end + 1
        elif text.startswith("//", index):
            newline = text.find("\n", index)
            index = length if newline < 0 else newline
        elif text.startswith("/*", index):
            close = text.find("*/", index + 2)
            index = length if close < 0 else close + 2
        elif char in "]}":
            # Drop a comma that only whitespace separates from this bracket.
            tail = len(out) - 1
            while tail >= 0 and not out[tail].strip():
                tail -= 1
            if tail >= 0 and out[tail] == ",":
                out[tail] = ""
            out.append(char)
            index += 1
        else:
            out.append(char)
            index += 1
    return "".join(out)


# The standard TOML reader copies the key once per dot, so a key with a hundred
# thousand of them takes minutes. No real key comes near this.
_MAX_KEY_DOTS = 1000


_TOML_STRING_RE = re.compile(r'"[^"\n]*"|\'[^\'\n]*\'')
# YAML aliases let a few hundred bytes stand for billions of values. A file
# whose parsed value is far larger than any real configuration is not read.
_MAX_EXPANDED_NODES = 200_000
_MAX_EXPANDED_CHARS = 5_000_000
_END = object()


def _too_many_key_dots(text: str) -> bool:
    """Dotted keys anywhere on a line, inline tables included; dots inside strings are not keys."""
    return any(
        _TOML_STRING_RE.sub("", line).count(".") > _MAX_KEY_DOTS
        for line in text.split("\n")
        if line.count(".") > _MAX_KEY_DOTS
    )


def _expands_reasonably(value: Any) -> bool:
    """Walk the parsed value lazily, counting repeats, and stop at the first sign of an alias bomb."""
    stack: list[Iterator[Any]] = [iter((value,))]
    count = chars = 0
    while stack:
        item = next(stack[-1], _END)
        if item is _END:
            stack.pop()
            continue
        count += 1
        if count > _MAX_EXPANDED_NODES:
            return False
        if isinstance(item, dict):
            stack.append(itertools.chain.from_iterable(item.items()))
        elif isinstance(item, list):
            stack.append(iter(item))
        else:
            chars += len(item) if isinstance(item, str) else 8
            if chars > _MAX_EXPANDED_CHARS:
                return False
    return True


_FLOW_BRACKET_RE = re.compile(r"[\[\]{}]")
_MAX_FLOW_DEPTH = 200


def _nests_too_deep(text: str) -> bool:
    """YAML inside hundreds of open brackets: reading it takes time that grows with their square."""
    depth = 0
    for bracket in _FLOW_BRACKET_RE.finditer(text):
        depth = depth + 1 if bracket.group(0) in "[{" else max(0, depth - 1)
        if depth > _MAX_FLOW_DEPTH:
            break
    else:
        return False
    # So many brackets can also stand in comments, scripts or quoted text. Only YAML's own count.
    depth = 0
    try:
        for token in yaml.scan(text, Loader=yaml.SafeLoader):
            if isinstance(token, (yaml.FlowSequenceStartToken, yaml.FlowMappingStartToken)):
                depth += 1
            elif isinstance(token, (yaml.FlowSequenceEndToken, yaml.FlowMappingEndToken)):
                depth -= 1
            if depth > _MAX_FLOW_DEPTH:
                return True
    except Exception:  # noqa: BLE001 - not YAML: the loader will say so
        return False
    return False


class BoundedLoader(yaml.SafeLoader):
    """SafeLoader that stops when merge keys (``<<: [*a, *a]``) multiply.

    PyYAML copies merged pairs while it builds the document, so ten lines that
    each merge the one before ten times are ten billion pairs before anyone can
    look at the result.
    """

    merged = 0

    def flatten_mapping(self, node: yaml.MappingNode) -> None:
        before = len(node.value)
        super().flatten_mapping(node)
        self.merged += max(0, len(node.value) - before)
        if self.merged > _MAX_EXPANDED_NODES:
            raise yaml.YAMLError("merge keys expand beyond any real configuration")


def yaml_documents(text: str, loader: Any = BoundedLoader) -> list[Any]:
    """The documents of a YAML file; none when it cannot be read.

    PyYAML raises more than ``YAMLError``: a date that does not exist
    (``2026-02-30``) is a ``ValueError``, ``!!timestamp soon`` an
    ``AttributeError``, and deep nesting a ``RecursionError``. A file from the
    scanned project must not choose which of them stops a check.
    """
    if _nests_too_deep(text):
        return []
    try:
        documents = list(yaml.load_all(text, Loader=loader))
    except Exception:  # noqa: BLE001 - see above
        return []
    return [document for document in documents if _expands_reasonably(document)]


def read_toml(text: str) -> dict[str, Any]:
    """The parsed TOML. Raises ``tomllib.TOMLDecodeError`` for anything that cannot be read."""
    if _too_many_key_dots(text):
        raise tomllib.TOMLDecodeError("a key has more than a thousand parts")
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        raise
    except (RecursionError, ValueError) as exc:  # nested too deep, or a number of thousands of digits
        raise tomllib.TOMLDecodeError(f"cannot be read ({type(exc).__name__})") from None


def parse_config(path: str, text: str) -> Any | None:
    """The parsed file, or None when it cannot be read as its format."""
    text = text.removeprefix("\ufeff")
    low = path.lower()
    try:
        if low.endswith(".toml"):
            return read_toml(text)
        if low.endswith((".yaml", ".yml")):
            documents = yaml_documents(text)
            return documents[0] if len(documents) == 1 else None
        try:
            return json.loads(text)
        except ValueError:
            return json.loads(_plain_json(text))
    except (ValueError, RecursionError):
        return None
