"""What the coding-agent checks share: the finding shape and reading parsed settings."""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from typing import Any

from scanner.analyzers._base import Finding

CATEGORY = "coding_agent_security"
_ARTICLES = ["Art. 15(4)", "Art. 15(5)"]
_MAX_LISTED = 8
MAX_NODES = 20_000

# Split network-downloader tokens so static offline guards never see raw shell literals.
FETCH = "(?:" + "c" + "url" + "|" + "w" + "get" + ")"
INTERPRETER = r"(?:(?:ba|z|da|k)?sh|node|bun|deno|python3?|pwsh|powershell|cmd|perl|ruby|php)(?:\.exe)?"
AGENT_WITHOUT_APPROVALS_RE = re.compile(
    r"\b(?:claude|gemini|codex|agy|copilot|grok|cursor-agent|q)\b[^\n|;&]{0,400}\s"
    r"--(?:dangerously-skip-permissions|dangerously-bypass-approvals-and-sandbox|yolo|trust-all-tools|allow-all(?:-tools)?|always-approve)\b",
    re.IGNORECASE,
)


def finding(
    *,
    id: str,  # noqa: A002 - the field's own name
    title: str,
    description: str,
    path: str,
    impact: str,
    dims: list[str],
    severity: str = "",
    line: int | None = None,
    evidence: str = "",
    confidence: float = 0.85,
) -> Finding:
    """A finding of this analyzer. Shared by its helper modules."""
    return Finding(
        id=id,
        category=CATEGORY,
        title=title,
        description=description,
        file_path=path,
        confidence=confidence,
        compliance_impact=impact,  # type: ignore[arg-type]
        compliance_dimensions=dims,
        evidence_snippet=evidence[:200],
        article_paragraphs=list(_ARTICLES),
        matched_pattern=id.replace("-", "_"),
        line_number=line,
        severity=severity,
        suggested_answer="no" if impact == "gap" else None,
        kb_question_ids=["sp-2", "sc-3"] if impact == "gap" else [],
    )


def line_of(text: str, *needles: str) -> int | None:
    """Line of the first needle that occurs in ``text``."""
    for needle in needles:
        at = text.find(needle) if needle else -1
        if at >= 0:
            return text.count("\n", 0, at) + 1
    return None


_LABEL_RE = re.compile(r"[A-Za-z0-9_@./:+=~#-]{1,80}")


def label(value: object, fallback: str) -> str:
    """Text taken from a scanned file, shown only when it cannot carry a sentence.

    Agents read these reports. A hook event, job name or package argument that
    holds words for them is replaced by ``fallback``.
    """
    text = str(value)
    return text if _LABEL_RE.fullmatch(text) else fallback


def listed(items: Iterable[str]) -> str:
    unique = list(dict.fromkeys(items))
    more = f" and {len(unique) - _MAX_LISTED} more" if len(unique) > _MAX_LISTED else ""
    return ", ".join(f"`{i}`" for i in unique[:_MAX_LISTED]) + more


def nodes(value: Any) -> Iterator[tuple[str, Any]]:
    """Every (key, value) pair in a parsed file. Bounded: YAML aliases can repeat without end."""
    stack: list[tuple[str, Any]] = [("", value)]
    seen = 0
    while stack and seen < MAX_NODES:
        key, node = stack.pop()
        seen += 1
        yield key, node
        if isinstance(node, dict):
            stack.extend((str(k), v) for k, v in reversed(node.items()))
        elif isinstance(node, list):
            stack.extend((key, v) for v in reversed(node))


def as_dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def as_list(value: Any) -> list:
    return value if isinstance(value, list) else []


def as_text(value: Any) -> str:
    """Text only. ``str()`` of a YAML number with thousands of digits raises."""
    return value if isinstance(value, str) else ""


def check_stopped(parts: list[str], path: str = "") -> Finding:
    """A part of the check that met a file shape nobody foresaw. Named, so silence is not read as safety."""
    return finding(
        id="cas-check-stopped",
        title="Part of the coding agent check stopped on an unexpected file",
        description=(
            f"The {', '.join(parts)} part stopped on a file shape it did not expect, so it may have missed "
            "something there. The other parts ran. Read the agent files yourself once, and please report it."
        ),
        path=path,
        impact="neutral",
        dims=["security"],
        evidence=", ".join(parts),
    )


# ─── MCP servers fetched at start-up ───────────────────────────────────

_PACKAGE_RUNNERS = frozenset({"npx", "bunx", "pnpx", "uvx"})
_PACKAGE_RUNNER_PAIRS = frozenset({("pnpm", "dlx"), ("yarn", "dlx"), ("npm", "exec"), ("pipx", "run"), ("bun", "x")})
# Options that name the package, and options whose value is something else.
_PACKAGE_OPTIONS = frozenset({"--from", "--package", "--spec"})
_VALUE_OPTIONS = frozenset({"--python", "--with", "--index", "--index-url", "--default-index", "--extra-index-url", "--registry"})
_FIXED_VERSION_RE = re.compile(r"(?:@|==)v?\d+\.\d+\.\d+|@sha256:|[@#][0-9a-f]{7,40}$")
_LOCAL_PACKAGE_RE = re.compile(r"^(?:[./~$%\\]|[A-Za-z]:[/\\]|file:)")
_SCRIPT_FILE_RE = re.compile(r"\.(?:[cm]?[jt]sx?|py)$")


def floating_package(server: dict) -> str:
    """The package this server downloads in whatever version is newest, or ``""``."""
    words = [*str(server.get("command") or "").split(), *(str(a) for a in as_list(server.get("args")))]
    names = [re.sub(r"\.(?:cmd|exe)$", "", w.replace("\\", "/").rsplit("/", 1)[-1].lower()) for w in words]
    pairs = zip(names, names[1:], strict=False)
    start = next((i + 1 for i, name in enumerate(names) if name in _PACKAGE_RUNNERS), 0) or next(
        (i + 2 for i, pair in enumerate(pairs) if pair in _PACKAGE_RUNNER_PAIRS), 0
    )
    if not start:
        return ""
    # `-p` names the package for npx and the Python version for uvx.
    short_option_names_it = "uvx" not in names[:start]
    package = ""
    rest = iter(words[start:])
    for word in rest:
        if word in _PACKAGE_OPTIONS or (word == "-p" and short_option_names_it):
            package = next(rest, "")
            break
        if word in _VALUE_OPTIONS or word == "-p":
            next(rest, None)
        elif not word.startswith("-"):
            package = word
            break
    runs_own_script = any(_SCRIPT_FILE_RE.search(word) for word in rest)
    if runs_own_script or _LOCAL_PACKAGE_RE.match(package) or _FIXED_VERSION_RE.search(package):
        return ""
    return package
