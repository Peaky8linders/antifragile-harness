"""Scanner base models shared by all specialized analyzers.

Provides:
- Pydantic models (Finding, AnalyzerResult, AnalyzerContext)
- Regex/file helpers (search_files, has_file, etc.)
- AST helpers (parse_python_imports, parse_python_functions, etc.)
- Compatibility stub (llm_assess) — semantic review lives in the host Claude Code / MCP client
"""

from __future__ import annotations

import ast
import re
import re._parser as _regex_parser  # type: ignore[import-not-found]
import warnings
from bisect import bisect_right
from collections.abc import Iterator
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

import structlog
from pydantic import BaseModel, Field, PrivateAttr, field_validator

from scanner.agent_files import CodingAgentFiles

logger = structlog.get_logger(__name__)


class Finding(BaseModel):
    """A single piece of evidence discovered by an analyzer.

    Agentic-AI taxonomy fields (added in v0.3, all default empty):

    * ``compound_risk_type`` — one of
      :class:`scanner.data.agentic_taxonomy.CompoundRiskType` values
      (cascading / emergent / attribution / temporal). Empty when the
      finding is not specifically agentic.
    * ``applicable_roles`` — operator-role IDs that owe the related
      obligation. Empty = applies to every role (legacy behaviour).
    * ``threat_categories`` — IDs from
      :class:`scanner.data.agentic_taxonomy.ThreatCategory`.
    """
    id: str = Field(description="Unique within analyzer, e.g. 'af-version-pin'")
    category: str = Field(description="Analyzer ID, e.g. 'ai_frameworks'")
    title: str
    description: str
    file_path: str
    confidence: float = Field(ge=0.0, le=1.0)
    compliance_impact: Literal["positive", "neutral", "gap"]
    compliance_dimensions: list[str] = Field(default_factory=list)
    evidence_snippet: str = Field(default="", max_length=200)
    kb_question_ids: list[str] = Field(default_factory=list)
    suggested_answer: Literal["yes", "partial", "no"] | None = None
    article_paragraphs: list[str] = Field(default_factory=list)
    iac_artifact_type: Literal["terraform", "cloudformation", "kubernetes",
                               "github_actions", "dockerfile", "compose"] | None = None
    # ── Agentic-AI compound-risk grounding (paper §10.4) ────────────────
    compound_risk_type: str = Field(default="", max_length=64)
    applicable_roles: list[str] = Field(default_factory=list, max_length=16)
    threat_categories: list[str] = Field(default_factory=list, max_length=16)
    # Every title this finding can carry, the oldest first. A team's exceptions, saved
    # baselines and code scanning alerts go by title and must survive a new wording.
    titles: tuple[str, ...] = ()
    # Entry in OWASP's Top 10 for Agentic Applications ("ASI04"), see scanner.data.asi.
    owasp_asi: str = Field(default="", max_length=5)
    # ── Real-world incident grounding (v0.4) ────────────────────────────
    # IDs from the vendored GenAI-incidents corpus (e.g. "INC-00671") that
    # exploited this gap class. Populated post-analysis by
    # ``scanner.incident_grounding`` — empty when the finding has no
    # crosswalkable threat/dimension signal, or for positive evidence.
    related_incidents: list[str] = Field(default_factory=list, max_length=8)
    # ── Violation-map grounding ──────────────────────────────────────────
    line_number: int | None = Field(default=None, ge=1)
    matched_pattern: str = Field(default="", max_length=200)
    severity: str = Field(default="", max_length=16)

    @field_validator("id", "title", "description", "file_path", "evidence_snippet", "matched_pattern", mode="before")
    @classmethod
    def _writable(cls, value: Any) -> Any:
        """Half a character (``\\ud800`` in a JSON file) cannot be written to a report."""
        return value.encode("utf-8", "replace").decode("utf-8") if isinstance(value, str) else value


class AnalyzerResult(BaseModel):
    """Return type of every specialized analyzer."""
    analyzer_id: str
    label: str
    findings: list[Finding] = Field(default_factory=list)
    score: float = Field(ge=0.0, le=100.0, default=0.0)
    file_count: int = Field(ge=0, default=0)
    graph_node_type: str = "model"
    graph_icon: str = ""
    connected_categories: list[str] = Field(default_factory=list)
    metadata: dict = Field(default_factory=dict)


class AnalyzerContext(BaseModel):
    """Shared input to all analyzers — constructed once from the scanned project tree."""
    model_config = {"arbitrary_types_allowed": True}

    files: dict[str, str] = Field(default_factory=dict, description="path → content (text only)")
    file_list: list[str] = Field(default_factory=list, description="All paths including binary")
    binary_files: dict[str, int] = Field(default_factory=dict, description="path → size")
    languages: dict[str, int] = Field(default_factory=dict, description="lang → count")
    agent_config_files: dict[str, str] = Field(
        default_factory=dict,
        description="Agent configuration files (.claude/*, etc.) → content",
    )
    # Kept apart from ``agent_config_files``: those are read as evidence about
    # Claude Code controls, these cover every agent and are checked for risk.
    coding_agent_files: CodingAgentFiles = Field(default_factory=CodingAgentFiles)
    extracted_role: str | None = Field(
        default=None,
        description="Optional declared OperatorRole value, e.g. 'deployer'",
    )

    # Per-scan AST parse cache (path → parsed Module | None). PrivateAttr so it
    # never serialises into JSON outputs. Populated lazily by parse_python_*
    # helpers via _cached_ast so each Python file is parsed at most once per scan.
    _ast_cache: dict = PrivateAttr(default_factory=dict)
    # Per-scan preprocessed code-line cache for search_code_files keyed by
    # (path, mask_strings) so docstring blanking and string/comment stripping
    # run at most once per file per scan instead of once per pattern call.
    _code_search_cache: dict = PrivateAttr(default_factory=dict)
    # Per-scan caches behind the search and AST helpers (see _lines,
    # _code_text, product_files and parse_python_*). Each is keyed so that a
    # context whose ``files`` were replaced never serves a stale entry.
    _lines_cache: dict = PrivateAttr(default_factory=dict)
    _code_text_cache: dict = PrivateAttr(default_factory=dict)
    _corpus_cache: dict = PrivateAttr(default_factory=dict)
    # Free-form per-scan cache for analyzers that derive their own view of a
    # file (tokens, call sites). Namespaced by analyzer: ``ctx._scratch["art50"]``.
    _scratch: dict = PrivateAttr(default_factory=dict)
    _product_files_cache: tuple | None = PrivateAttr(default=None)
    _parse_cache: dict = PrivateAttr(default_factory=dict)


# ─── Test-fixture exclusion (use/mention discipline) ────────────────────

_FIXTURE_SEGMENTS = frozenset({"test", "tests", "__tests__", "fixture", "fixtures"})
# `.test.mjs`, `.spec.cts` too: those files are read since 0.18.5, and a test
# for an MCP server was being checked as the server itself.
_FIXTURE_FILE_RE = re.compile(
    r"(^|/)(test_[^/]+|conftest)\.py$|[^/]*\.(spec|test)\.[cm]?[jt]sx?$", re.IGNORECASE
)


def is_non_product_path(path: str) -> bool:
    """True when ``path`` is a test fixture or test file — a file that simulates
    another system for testing, not the scanned product's own code.

    Deliberately narrow: keys on token-boundary path segments + test-file naming
    so ``docs/``, ``examples/``, ``scripts/`` stay eligible for analyzers that
    legitimately inspect them, while ``tests/fixtures/iac/k8s_bad.yaml`` and
    ``test_app.py`` are excluded.
    """
    low = path.lower().replace("\\", "/")
    if _FIXTURE_FILE_RE.search(low):
        return True
    return any(seg in _FIXTURE_SEGMENTS for seg in low.split("/")[:-1])


def product_files(ctx: AnalyzerContext) -> list[tuple[str, str]]:
    """``ctx.files`` items with test fixtures / test files removed."""
    cached = ctx._product_files_cache
    if cached is None or cached[0] != len(ctx.files):
        items = [(p, c) for p, c in ctx.files.items() if not is_non_product_path(p)]
        cached = ctx._product_files_cache = (len(ctx.files), items)
    return list(cached[1])


# ─── Fast, exact per-line search ────────────────────────────────────────
#
# Every detector pattern is matched one line at a time. Done literally, that
# is a regex call per line per pattern, and Python's regex engine spends about
# 50 ns per character on a case-insensitive pattern: one analyzer made 11
# million calls on a 37 MB repository and a full scan took fifteen minutes.
#
# The helpers below return exactly what that loop returns, and skip most of it.
#
# 1. **Required literals.** ``torch\.load\s*\(`` cannot match a line that does
#    not contain ``torch.load``, and ``model.*fit|route.*human`` cannot match a
#    line that holds neither both of ``model`` and ``fit`` nor both of ``route``
#    and ``human``. Those requirements are read from the pattern's parse tree
#    (:func:`required_literals`). Plain substring search over the lower-cased
#    bytes of every file (:class:`_Corpus`), hundreds of times faster than the
#    regex engine, then names the few lines that can match, and the regex runs
#    on those lines only.
# 2. **First hit.** A pattern with no usable literal is searched once over the
#    whole text, and the per-line loop starts at the line of the first hit.
#
# Both are exact. (1) only ever uses text a match *must* contain, compared
# case-insensitively, so it can skip a line but never a matching one. (2) holds
# because a match inside one line is also a match at the same place in the
# whole text when ``^`` and ``$`` keep meaning line edges (``re.MULTILINE``),
# so the first matching line cannot come before the first hit. That argument
# fails only for constructs that can look past the end of the line and say no
# (negative lookarounds, ``\A``/``\Z``) or that refuse to backtrack (atomic
# groups, possessive quantifiers); patterns using them keep the plain loop.
_PREFILTER_UNSAFE = ("(?!", "(?<!", "\\A", "\\Z", "(?>", "*+", "++", "?+", "}+")
_MIN_LITERAL_LENGTH = 2
_MAX_ALTERNATIVES = 64
# 3. **Long lines in windows.** ``aws.*secrets.*manager`` takes time that grows
#    with the cube of a line that repeats its first two words: 5 seconds for
#    6,000 characters, and a scanned file may hold 2 MB on one line. Minified
#    bundles have such lines and a planted file can. A line longer than this is
#    matched in overlapping windows, so the time grows with the file and no
#    more. A match longer than half a window can be missed there; words that far
#    apart on one line were not evidence of anything.
_LONG_LINE = 600
# What a match may need to see beyond its last character. Where a window cuts the
# text, such a match is left to the next window, which holds it whole.
_LOOKS_AHEAD = ("$", "\\b", "\\B", "\\Z", "(?!", "(?=")
_REPEAT_OPS = frozenset({"MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"})
# Zero-width nodes: they consume nothing, so a literal run continues across them.
_ZERO_WIDTH_OPS = frozenset({"AT", "ASSERT", "ASSERT_NOT"})

# A pattern's literal requirement: a line can match only if it contains every
# literal of at least one alternative. Empty means nothing is known and
# nothing may be skipped.
Clauses = tuple[tuple[str, ...], ...]
_Requirement = list[frozenset[str]]


def _fold(text: str) -> str:
    """Lower-case ``text`` the way a case-insensitive regex compares ASCII letters.

    Three characters need help. ``re.IGNORECASE`` lets ``i`` match dotless
    ``ı`` and ``s`` match long ``ſ``, which ``str.lower`` leaves alone; and it
    lets ``i`` match dotted capital ``İ``, which ``str.lower`` turns into ``i``
    plus a combining dot, splitting a word such as ``İNPUT`` in two. A test
    checks every Unicode character against the regex engine.
    """
    if text.isascii():
        return text.lower()
    if "\u0130" in text:
        text = text.replace("\u0130", "i")
    folded = text.lower()
    if "\u0131" in folded:
        folded = folded.replace("\u0131", "i")
    if "\u017f" in folded:
        folded = folded.replace("\u017f", "s")
    return folded


fold_text = _fold


def has_long_line(text: str) -> bool:
    """True when some line of ``text`` is matched in windows (see ``_LONG_LINE``)."""
    return len(text) > _LONG_LINE and max(map(len, text.split("\n"))) > _LONG_LINE


def _search_windows(
    compiled: re.Pattern[str], text: str, begin: int = 0, limit: int | None = None
) -> re.Match[str] | None:
    """The first match in ``text[begin:limit]``, one long line, read in overlapping windows."""
    looks_ahead = any(token in compiled.pattern for token in _LOOKS_AHEAD)
    limit = len(text) if limit is None else limit
    for start in range(begin, limit, _LONG_LINE // 2):
        end = min(start + _LONG_LINE, limit)
        at = start
        for _ in range(20):
            match = compiled.search(text, at, end)
            if match is None:
                break
            if not looks_ahead or end == limit:
                return match
            # The window's edge is not the edge of a word or of the line, and what a
            # `(?!...)` excludes may stand just behind it: look again with more text.
            far = min(match.start() + 4 * _LONG_LINE, limit)
            sure = compiled.match(text, match.start(), far)
            if sure and (sure.end() < far or far == limit):
                return sure
            at = match.start() + 1
        if end >= limit:
            break
    return None


def bounded_search(compiled: re.Pattern[str], text: str) -> re.Match[str] | None:
    """``compiled.search(text)`` in time that grows with the text, however its lines are built.

    For patterns written for ordinary code (``stripe.*refunds``) and run over text
    from a scanned file. Ordinary lines are searched as they are, together; only a
    long line is read in windows.
    """
    if not has_long_line(text):
        return compiled.search(text)
    ordinary = line = 0
    while line <= len(text):
        end = text.find("\n", line)
        end = len(text) if end == -1 else end
        if end - line > _LONG_LINE:
            match = (compiled.search(text, ordinary, line) if ordinary < line else None) or _search_windows(compiled, text, line, end)
            if match:
                return match
            ordinary = end + 1
        line = end + 1
    return compiled.search(text, ordinary) if ordinary < len(text) else None


def _strength(requirement: _Requirement) -> tuple[int, int]:
    """Higher is more selective: the weakest alternative's longest literal, then fewer alternatives."""
    return (
        min(max((len(lit) for lit in alternative), default=0) for alternative in requirement),
        -len(requirement),
    )


def _both(left: _Requirement, right: _Requirement) -> _Requirement:
    """Requirement of two parts that must both appear in a match."""
    if frozenset() in left:
        return right
    if frozenset() in right:
        return left
    if len(left) * len(right) > _MAX_ALTERNATIVES:
        return max(left, right, key=_strength)
    return list(dict.fromkeys(a | b for a in left for b in right))


def _literal_requirement(sequence: Any) -> _Requirement:
    """What a parsed regex sequence forces every match to contain.

    Each returned set is one alternative; a match contains every literal of at
    least one. ``[frozenset()]`` means "no requirement".
    """
    requirement: _Requirement = [frozenset()]
    run: list[str] = []

    def flush() -> None:
        nonlocal requirement
        if run:
            literal = "".join(run).lower()
            run.clear()
            if len(literal) >= _MIN_LITERAL_LENGTH and literal.isascii() and "\n" not in literal:
                requirement = _both(requirement, [frozenset({literal})])

    for op, arg in sequence:
        name = str(op)
        if name == "LITERAL":
            run.append(chr(arg))
            continue
        if name in _ZERO_WIDTH_OPS:
            continue
        flush()
        if name == "SUBPATTERN":
            requirement = _both(requirement, _literal_requirement(arg[3]))
        elif name == "ATOMIC_GROUP":
            requirement = _both(requirement, _literal_requirement(arg))
        elif name == "BRANCH":
            alternatives: _Requirement = []
            for alternative in arg[1]:
                alternatives.extend(_literal_requirement(alternative))
            alternatives = list(dict.fromkeys(alternatives))
            if frozenset() not in alternatives and len(alternatives) <= _MAX_ALTERNATIVES:
                requirement = _both(requirement, alternatives)
        elif name in _REPEAT_OPS and arg[0] >= 1:
            requirement = _both(requirement, _literal_requirement(arg[2]))
        # Character classes, wildcards, optional parts and back-references
        # promise no particular text.
    flush()
    return requirement


@lru_cache(maxsize=4096)
def required_literals(pattern: str, flags: int = 0) -> Clauses:
    """Lower-cased literal text a line must contain to match ``pattern``.

    A tuple of alternatives; a line can match only if it contains every literal
    of at least one of them (compared case-insensitively). Empty when the
    pattern promises nothing usable, in which case nothing may be skipped.
    """
    try:
        requirement = _literal_requirement(_regex_parser.parse(pattern, flags))
    except Exception:  # noqa: BLE001 - the parser is a CPython internal; never let it break a scan
        return ()
    if frozenset() in requirement:
        return ()
    return tuple(sorted(
        tuple(sorted(alternative, key=lambda lit: (-len(lit), lit))) for alternative in requirement
    ))


def may_contain_match(clauses: Clauses, folded_text: str) -> bool:
    """False only when ``folded_text`` (see :func:`fold_text`) cannot hold a match."""
    return not clauses or any(
        all(lit in folded_text for lit in alternative) for alternative in clauses
    )


def _pieces(pattern: str) -> list[list[str]]:
    """Top-level alternatives of a pattern, each as ``[piece, wildcard, piece, ...]``.

    The wildcards are the ``.*`` and ``.*?`` outside every group.
    """
    branches: list[list[str]] = [[""]]
    depth = index = 0
    in_class = False
    while index < len(pattern):
        char = pattern[index]
        size = 1
        if char == "\\":
            size = 2
        elif in_class:
            in_class = char != "]"
        elif char == "[":
            in_class = True
            # `[]...]` and `[^]...]`: a bracket in first place is a member
            size = 3 if pattern.startswith("[^]", index) else 2 if pattern.startswith("[]", index) else 1
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        elif char == "|" and not depth:
            branches.append([""])
            index += 1
            continue
        elif not depth and pattern.startswith(".*", index) and pattern[index + 2:index + 3] != "+":
            wildcard = pattern[index:index + (3 if pattern.startswith(".*?", index) else 2)]
            branches[-1] += [wildcard, ""]
            index += len(wildcard)
            continue
        branches[-1][-1] += pattern[index:index + size]
        index += size
    return branches


def _is_plain(piece: str) -> bool:
    """A piece whose first match ends as early as any could.

    Nothing in it repeats or is optional, and no alternative starts another
    (``foobar|foo``): the piece then never holds text that what follows needs.
    """
    def plain(sequence: Any) -> bool:
        for op, arg in sequence:
            name = str(op)
            if name == "BRANCH":
                written = [[value for kind, value in alternative if str(kind) == "LITERAL"] for alternative in arg[1]]
                if any(len(text) != len(alternative) for text, alternative in zip(written, arg[1], strict=True)):
                    return False
                if any(one is not other and other[:len(one)] == one for one in written for other in written):
                    return False
            elif name == "SUBPATTERN":
                if not plain(arg[3]):
                    return False
            elif name not in ("LITERAL", "NOT_LITERAL", "IN", "ANY", "AT"):
                return False
        return True

    try:
        return bool(piece) and plain(_regex_parser.parse(piece.lower()))
    except Exception:  # noqa: BLE001 - a CPython internal, or a piece that is no pattern by itself
        return False


@lru_cache(maxsize=4096)
def one_pass(pattern: str) -> str:
    """``pattern`` with every ``A.*B.*C`` written so that it gives up after one try per ``A``.

    When ``A`` and ``B`` are found and no ``C`` follows, the engine goes back to
    the next ``B``, and the next, although less text follows each of them. On a
    line that repeats ``A B`` that is the cube of its length. An atomic group
    keeps the first ``B``. Which lines match stays the same, because only a
    ``B`` that is plain text is kept (see :func:`_is_plain`).
    """
    if pattern.count(".*") < 2 or "(?i" in pattern or "(?x" in pattern:
        return pattern
    rebuilt: list[str] = []
    for parts in _pieces(pattern):
        between = parts[2:-1:2]
        if between and all(_is_plain(piece) for piece in between):
            parts = [parts[0], *(f"(?>.*?{piece})" for piece in between), *parts[-2:]]
        rebuilt.append("".join(parts))
    return "|".join(rebuilt)


def on_a_long_line(pattern: str, flags: int, text: str) -> str:
    """The first long line of ``text`` that holds the parts of ``pattern`` in order, however far apart.

    Windows miss a match longer than half of one. That is right for evidence, and
    wrong for a safeguard whose absence is reported: there, look for each part
    after the one before it.
    """
    for line in text.split("\n"):
        if len(line) <= _LONG_LINE:
            continue
        for parts in _pieces(pattern):
            position = 0
            for piece in filter(None, parts[::2]):
                match = _search_windows(re.compile(piece, flags), line, position)
                if match is None:
                    break
                position = match.end()
            else:
                return line
    return ""


class _SearchPlan:
    """A compiled detector pattern with its two exact shortcuts."""

    __slots__ = ("compiled", "prefilter", "literals")

    def __init__(self, pattern: str, flags: int) -> None:
        self.compiled: re.Pattern[str] = re.compile(one_pass(pattern), flags)
        self.prefilter: re.Pattern[str] | None = (
            None
            if any(token in pattern for token in _PREFILTER_UNSAFE)
            else re.compile(pattern, flags | re.MULTILINE)
        )
        self.literals: tuple[tuple[bytes, ...], ...] = tuple(
            tuple(lit.encode("ascii") for lit in alternative)
            for alternative in required_literals(pattern, flags)
        )


_PLANS: dict[tuple[str, int], _SearchPlan | None] = {}


def _search_plan(pattern: str, flags: int) -> _SearchPlan | None:
    """The cached plan for a pattern, or ``None`` when the pattern does not compile."""
    key = (pattern, int(flags))
    if key not in _PLANS:
        try:
            _PLANS[key] = _SearchPlan(pattern, flags)
        except re.error:
            _PLANS[key] = None
    return _PLANS[key]


class _Corpus:
    """Many files' folded text as one byte string: "which lines can hold this literal?".

    Literals are ASCII, and an ASCII byte never occurs inside a multi-byte
    UTF-8 character, so searching the encoded bytes finds exactly what
    searching the text would. Bytes are compact and their search is the
    fastest CPython has.
    """

    __slots__ = ("paths", "index", "starts", "ends", "data", "_files", "_candidates", "_long")

    def __init__(self, parts: list[tuple[str, str]]) -> None:
        self.paths = [path for path, _ in parts]
        self.index = {path: i for i, path in enumerate(self.paths)}
        self.starts: list[int] = []
        self.ends: list[int] = []
        blobs: list[bytes] = []
        offset = 0
        for _, text in parts:
            blob = _fold(text).encode("utf-8", "replace")
            blobs.append(blob)
            self.starts.append(offset)
            offset += len(blob)
            self.ends.append(offset)
            offset += 1
        # Literals never contain a newline, so none can straddle two files.
        self.data = b"\n".join(blobs)
        self._long: dict[str, bool] = {}
        self._files: dict[bytes, frozenset[int]] = {}
        self._candidates: dict[tuple[tuple[bytes, ...], ...], frozenset[str]] = {}

    def has_long_line(self, path: str, lines: list[str]) -> bool:
        """Whether one of the file's ``lines`` has to be matched in windows; asked once per file."""
        long = self._long.get(path)
        if long is None:
            long = self._long[path] = max(map(len, lines), default=0) > _LONG_LINE
        return long

    def _files_with(self, literal: bytes) -> frozenset[int]:
        hit = self._files.get(literal)
        if hit is None:
            found: set[int] = set()
            data, starts = self.data, self.starts
            position = data.find(literal)
            while position != -1:
                index = bisect_right(starts, position) - 1
                found.add(index)
                if index + 1 >= len(starts):
                    break
                position = data.find(literal, starts[index + 1])
            hit = self._files[literal] = frozenset(found)
        return hit

    def candidates(self, literals: tuple[tuple[bytes, ...], ...]) -> frozenset[str] | None:
        """Files that can hold a match; ``None`` means "every file"."""
        if not literals:
            return None
        cached = self._candidates.get(literals)
        if cached is None:
            data, starts, ends = self.data, self.starts, self.ends
            found: set[int] = set()
            for alternative in literals:
                files = self._files_with(alternative[0])
                for literal in alternative[1:]:
                    if not files:
                        break
                    files = frozenset(
                        i for i in files if data.find(literal, starts[i], ends[i]) != -1
                    )
                found.update(files)
            cached = self._candidates[literals] = frozenset(self.paths[i] for i in found)
        return cached

    def candidate_lines(self, path: str, literals: tuple[tuple[bytes, ...], ...]) -> list[int]:
        """Ascending indexes of the file's lines that hold every literal of some alternative."""
        index = self.index[path]
        data, start, end = self.data, self.starts[index], self.ends[index]
        positions: list[int] = []
        for alternative in literals:
            first, rest = alternative[0], alternative[1:]
            position = data.find(first, start, end)
            while position != -1:
                line_end = data.find(b"\n", position, end)
                if line_end == -1:
                    line_end = end
                if rest:
                    before = data.rfind(b"\n", start, position)
                    line_start = start if before == -1 else before + 1
                    if all(data.find(lit, line_start, line_end) != -1 for lit in rest):
                        positions.append(position)
                else:
                    positions.append(position)
                if line_end >= end:
                    break
                position = data.find(first, line_end + 1, end)
        if not positions:
            return []
        positions.sort()
        lines: list[int] = []
        line, previous = 0, start
        for position in positions:
            line += data.count(b"\n", previous, position)
            previous = position
            if not lines or lines[-1] != line:
                lines.append(line)
        return lines


def _corpus(ctx: AnalyzerContext, kind: str) -> _Corpus:
    """Per-scan corpus: ``raw`` file contents, or ``code``/``code-unmasked`` searchable lines."""
    cached = ctx._corpus_cache.get(kind)
    if cached is None or cached[0] != len(ctx.files):
        if kind == "raw":
            parts = list(ctx.files.items())
        else:
            mask = kind == "code"
            parts = [
                (path, _code_text(ctx, path, content, mask)[1])
                for path, content in ctx.files.items()
                if _suffix(path) in _CODE_EXTENSIONS
            ]
        cached = ctx._corpus_cache[kind] = (len(ctx.files), _Corpus(parts))
    return cached[1]  # type: ignore[no-any-return]


def candidate_files(ctx: AnalyzerContext, pattern: str, flags: int = re.IGNORECASE) -> frozenset[str] | None:
    """Files whose content can match ``pattern`` on some line; ``None`` means "any file".

    For analyzers that run their own per-line loops: skip a file that is not in
    the returned set and the result is unchanged.
    """
    plan = _search_plan(pattern, flags)
    if plan is None:
        return frozenset()
    return _corpus(ctx, "raw").candidates(plan.literals)


def _first_candidate_line(prefilter: re.Pattern[str] | None, text: str) -> int | None:
    """Index of the first line that can match, or ``None`` when no line can."""
    if prefilter is None:
        return 0
    hit = prefilter.search(text)
    if hit is None:
        return None
    return text.count("\n", 0, hit.start())


def _matching_lines(
    plan: _SearchPlan, corpus: _Corpus, path: str, lines: list[str], text: str
) -> Iterator[int]:
    """Indexes of the lines of ``path`` that match, in order: what a loop over every line finds.

    ``lines`` are the strings to match and ``text`` is the same lines joined by
    newlines, as given to ``corpus``.
    """
    search = plan.compiled.search
    if corpus.has_long_line(path, lines):
        for index in corpus.candidate_lines(path, plan.literals) if plan.literals else range(len(lines)):
            line = lines[index]
            if search(line) if len(line) <= _LONG_LINE else _search_windows(plan.compiled, line):
                yield index
        return
    if plan.literals:
        for index in corpus.candidate_lines(path, plan.literals):
            if search(lines[index]):
                yield index
        return
    start = _first_candidate_line(plan.prefilter, text)
    if start is None:
        return
    for index in range(start, len(lines)):
        if search(lines[index]):
            yield index


def _lines(ctx: AnalyzerContext, path: str, content: str) -> list[str]:
    """``content.split("\\n")``, split once per file per scan."""
    cached = ctx._lines_cache.get(path)
    if cached is None or cached[0] is not content:
        cached = ctx._lines_cache[path] = (content, content.split("\n"))
    return cached[1]  # type: ignore[no-any-return]


@lru_cache(maxsize=65536)
def _suffix(path: str) -> str:
    return Path(path).suffix.lower()


# ─── Helpers for analyzers ──────────────────────────────────────────────


def search_files(
    ctx: AnalyzerContext,
    pattern: str,
    flags: int = re.IGNORECASE,
    include_non_product: bool = False,
) -> list[tuple[str, str]]:
    """Search text files for a regex pattern. Returns [(file_path, matched_line)].

    Test fixtures / test files are excluded by default. Analyzers whose subject
    IS the test surface (e.g. ``test_suite``) pass ``include_non_product=True``.
    """
    plan = _search_plan(pattern, flags)
    if plan is None:
        logger.warning("search_files_bad_pattern", pattern=pattern[:50])
        return []
    corpus = _corpus(ctx, "raw")
    candidates = corpus.candidates(plan.literals)
    results = []
    items = ctx.files.items() if include_non_product else product_files(ctx)
    for path, content in items:
        if candidates is not None and path not in candidates:
            continue
        lines = _lines(ctx, path, content)
        for idx in _matching_lines(plan, corpus, path, lines, content):
            results.append((path, lines[idx].strip()[:200]))
            break  # one match per file is enough
    return results


def search_files_with_lines(
    ctx: AnalyzerContext,
    pattern: str,
    flags: int = re.IGNORECASE,
    max_matches_per_file: int = 5,
    include_non_product: bool = False,
) -> list[tuple[str, int, str, str]]:
    """Line-aware search variant returning ``[(file_path, line_number, matched_text, pattern), ...]``.

    ``line_number`` is 1-indexed and ``matched_text`` is the stripped source line
    (with soft-wrap continuation for short lines) truncated to 200 chars.
    """
    plan = _search_plan(pattern, flags)
    if plan is None:
        logger.warning("search_files_with_lines_bad_pattern", pattern=pattern[:50])
        return []
    corpus = _corpus(ctx, "raw")
    candidates = corpus.candidates(plan.literals)
    results: list[tuple[str, int, str, str]] = []
    items = ctx.files.items() if include_non_product else product_files(ctx)
    for path, content in items:
        if candidates is not None and path not in candidates:
            continue
        per_file = 0
        file_lines = _lines(ctx, path, content)
        for idx in _matching_lines(plan, corpus, path, file_lines, content):
            ctx_line = file_lines[idx].strip()
            if len(ctx_line) < 150 and idx + 1 < len(file_lines):
                nxt = file_lines[idx + 1].strip()
                if nxt and len(ctx_line) + 1 + len(nxt) <= 200:
                    ctx_line = ctx_line + " " + nxt
            results.append((path, idx + 1, ctx_line[:200], pattern))
            per_file += 1
            if per_file >= max_matches_per_file:
                break
    return results


def has_file(ctx: AnalyzerContext, pattern: str) -> list[str]:
    """Find files matching a regex pattern (case-insensitive)."""
    try:
        compiled = re.compile(pattern, re.IGNORECASE)
    except re.error:
        logger.warning("has_file_bad_pattern", pattern=pattern[:50])
        return []
    return [p for p in ctx.file_list if compiled.search(p)]


# Extensions treated as source/config code by search_code_files.
_CODE_EXTENSIONS: frozenset[str] = frozenset({
    ".py", ".js", ".ts", ".tsx", ".jsx", ".java", ".rs", ".go",
    ".r", ".jl", ".rb", ".c", ".cpp", ".cs", ".swift", ".kt",
    ".scala", ".sh", ".yaml", ".yml", ".toml", ".cfg", ".ini",
    ".tf", ".hcl", ".dockerfile", ".mjs", ".cjs", ".mts", ".cts",
})

# Lines that define a detector rather than exhibit a pattern.
_DETECTOR_DEF_RE = re.compile(r"_(PATTERNS?|SIGNALS?|REGEX)\s*[:=]")

# Single-line string-literal spans (raw or not) — detector tables mention
# patterns inside string literals (`(r"torch\\.load...", "torch.load ...")`)
# while real operational calls live outside them. Masking literals before
# matching stops table self-matches. Detectors that intentionally look *inside*
# string content (e.g. `model = "gpt-4"` literals) must use search_files
# directly instead of this helper.
_STR_LITERAL_RE = re.compile(r"[rR]?(\"[^\"\n]*\"|'[^'\n]*')")

# Triple-quoted spans — module/class docstrings are prose, not code. The
# analyzer's own docstring ("emerging stacks (AG2, OpenDevin, MetaGPT)")
# must not count as a runtime dependency. Blanked line-preservingly so
# evidence snippets still align with original lines.
_TRIPLE_QUOTED_RE = re.compile(r'"""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\'')


def _preprocessed_code_lines(
    ctx: AnalyzerContext,
    path: str,
    content: str,
    mask_strings: bool,
) -> list[tuple[int, str, str]]:
    """Return cached ``[(line_no, raw_line, searchable_line)]`` for a code file.

    Docstring blanking and comment/detector filtering run once per file
    (cached under ``(path, None)``), and string-literal masking + trailing
    comment stripping run at most once per ``(path, mask_strings)`` pair.
    """
    cache = ctx._code_search_cache
    key = (path, mask_strings)
    cached: list[tuple[int, str, str]] | None = cache.get(key)
    if cached is not None:
        return cached

    suffix = _suffix(path)
    base_key = (path, None)
    base_lines: list[tuple[int, str, str]] | None = cache.get(base_key)
    if base_lines is None:
        masked = _TRIPLE_QUOTED_RE.sub(
            lambda m: "\n" * m.group(0).count("\n"), content
        )
        base_lines = []
        for line_no, (line, mline) in enumerate(
            zip(content.split("\n"), masked.split("\n"), strict=True), start=1
        ):
            stripped = mline.strip()
            if not stripped:
                continue
            if stripped.startswith("#") or stripped.startswith("//"):
                continue
            if "search_files(" in mline:
                continue
            if _DETECTOR_DEF_RE.search(mline):
                continue
            base_lines.append((line_no, line, mline))
        cache[base_key] = base_lines

    out: list[tuple[int, str, str]] = []
    for line_no, raw_line, mline in base_lines:
        probe = (
            _STR_LITERAL_RE.sub(lambda m: " " * len(m.group(0)), mline)
            if mask_strings
            else mline
        )
        probe = _strip_trailing_comment(probe, suffix)
        if probe:
            out.append((line_no, raw_line, probe))
    cache[key] = out
    return out


def _code_text(
    ctx: AnalyzerContext,
    path: str,
    content: str,
    mask_strings: bool,
) -> tuple[list[tuple[int, str, str]], str, list[str]]:
    """A code file's searchable lines, the same lines joined, and the bare line strings."""
    key = (path, mask_strings)
    cached = ctx._code_text_cache.get(key)
    if cached is None:
        lines = _preprocessed_code_lines(ctx, path, content, mask_strings)
        probes = [probe for _, _, probe in lines]
        cached = ctx._code_text_cache[key] = (lines, "\n".join(probes), probes)
    return cached  # type: ignore[no-any-return]


def search_code_files(
    ctx: AnalyzerContext,
    pattern: str,
    flags: int = re.IGNORECASE,
    *,
    mask_strings: bool = True,
    include_non_product: bool = False,
) -> list[tuple[str, str]]:
    """Search code/config files for a regex pattern — prose- and self-match-free.

    Same contract as :func:`search_files` (one ``(path, line)`` per file) but:

    * only source/config extensions (``_CODE_EXTENSIONS``) — README/CHANGELOG/
      vendored-JSON prose never counts as code evidence;
    * test fixtures / test files are excluded by default via :func:`product_files`
      unless ``include_non_product=True``;
    * full-line comments (``#``, ``//``) are skipped — a heuristic description
      is not an implementation;
    * trailing comments are stripped too (extension-aware: ``#`` for
      Python/TOML/YAML/shell, ``//`` for JS/TS/C-family — never Python's ``//``
      floor division or a ``://`` URL). A comment that documents a pattern next
      to the detector table was matching as evidence.
    * detector-definition lines are skipped — a ``search_files(...)`` call or a
      ``*_PATTERNS``/``*_SIGNALS``/``*_REGEX`` assignment inside an analyzer
      is the detector describing itself, not target code exhibiting the pattern.
    """
    plan = _search_plan(pattern, flags)
    if plan is None:
        logger.warning("search_code_files_bad_pattern", pattern=pattern[:50])
        return []
    # Patterns that themselves look inside string content (they contain a
    # quote) match against the unmasked line — e.g. `model = "gpt-4"` literals.
    # All other patterns match against the literal-masked line so detector-table
    # strings never count as code evidence.
    effective_mask = mask_strings and '"' not in pattern and "'" not in pattern
    corpus = _corpus(ctx, "code" if effective_mask else "code-unmasked")
    candidates = corpus.candidates(plan.literals)
    results = []
    items = ctx.files.items() if include_non_product else product_files(ctx)
    for path, content in items:
        if candidates is not None and path not in candidates:
            continue
        if _suffix(path) not in _CODE_EXTENSIONS:
            continue
        lines, joined, probes = _code_text(ctx, path, content, effective_mask)
        for idx in _matching_lines(plan, corpus, path, probes, joined):
            results.append((path, lines[idx][1].strip()[:200]))
            break
    return results


# Comment syntax per extension family. Only these two styles are handled; a
# line-continuation comment (`/* */`) is not stripped because our detector
# tables do not use it and stripping it could cut real code.
_HASH_COMMENT_EXTENSIONS = frozenset({
    ".py", ".rb", ".sh", ".toml", ".yaml", ".yml", ".cfg", ".ini",
    ".tf", ".hcl", ".dockerfile", ".r", ".jl", ".pl", ".ps1",
})
_SLASH_COMMENT_EXTENSIONS = frozenset({
    ".js", ".jsx", ".ts", ".tsx", ".java", ".rs", ".go", ".c", ".cpp",
    ".h", ".cs", ".swift", ".kt", ".scala", ".mjs", ".cjs", ".mts", ".cts",
})
_HASH_COMMENT_RE = re.compile(r"(?:^|(?<=\s))#")


# `//` that is not `://` and not Python's floor-division operator (Python never
# reaches this branch — it is not in _SLASH_COMMENT_EXTENSIONS).
_SLASH_COMMENT_RE = re.compile(r"(?<!:)//")


def _strip_trailing_comment(line: str, suffix: str) -> str:
    """Drop a line's trailing comment, honouring the file's comment syntax.

    Called after string literals are masked, so a ``#`` or ``//`` that survives
    is (almost always) a real comment marker rather than text inside a string.
    """
    if suffix in _HASH_COMMENT_EXTENSIONS:
        marker = _HASH_COMMENT_RE.search(line)
        if marker:
            return line[: marker.start()]
    elif suffix in _SLASH_COMMENT_EXTENSIONS:
        marker = _SLASH_COMMENT_RE.search(line)
        if marker:
            return line[: marker.start()]
    return line


# Test/fixture trees: synthetic code (test harnesses, sample projects, string
# fixtures) describes a system, it does not run it. Using it as runtime
# evidence inflates detections (a fixture importing torch made the scanner
# classify itself as a classical-ML project) and raises phantom gaps.
_TEST_PATH_RE = re.compile(
    r"(^|/)(tests?|__tests__|specs?|fixtures?|testdata|test_data|examples?)(/|$)"
    r"|(^|/)test_[^/]*\.py$"
    r"|(^|/)(conftest|setup_tests)\.py$"
    r"|_test\.py$"
    r"|\.(test|spec)\.[cm]?[jt]sx?$",
    re.IGNORECASE,
)


# Prompt assets are runtime artefacts even though they hold no SDK calls.
_PROMPT_ASSET_RE = re.compile(
    r"(^|/)(prompts?|prompt_templates?)/|\.(prompt|jinja2?|j2|mustache|tmpl)$",
    re.IGNORECASE,
)


def is_test_path(path: str) -> bool:
    """True for test/spec/fixture paths (synthetic code, not runtime evidence)."""
    return bool(_TEST_PATH_RE.search((path or "").replace("\\", "/")))


def is_prompt_asset(path: str) -> bool:
    """True for prompt/template asset paths (md, txt, jinja, ...)."""
    return bool(_PROMPT_ASSET_RE.search((path or "").replace("\\", "/")))


def count_matches(ctx: AnalyzerContext, pattern: str) -> int:
    """Count files containing a pattern."""
    return len(search_files(ctx, pattern))


def file_content(ctx: AnalyzerContext, path: str) -> str | None:
    """Get content of a specific file (case-insensitive match)."""
    path_lower = path.lower()
    for p, content in ctx.files.items():
        if p.lower() == path_lower or p.lower().endswith("/" + path_lower):
            return content
    return None


def any_file_contains(ctx: AnalyzerContext, filenames: list[str]) -> list[str]:
    """Check which of the given filenames exist in the project."""
    found = []
    file_list_lower = {p.lower(): p for p in ctx.file_list}
    for name in filenames:
        name_lower = name.lower()
        for path_lower, path in file_list_lower.items():
            if path_lower.endswith(name_lower) or path_lower.endswith("/" + name_lower):
                found.append(path)
                break
    return found


# ─── AST Helpers (Python files only) ────────────────────────────────────


class PythonImport(BaseModel):
    """A resolved Python import from AST analysis."""
    module: str
    names: list[str] = Field(default_factory=list)
    is_from: bool = False
    file_path: str = ""
    line: int = 0


class PythonFunction(BaseModel):
    """A Python function/method extracted from AST."""
    name: str
    file_path: str = ""
    line: int = 0
    decorators: list[str] = Field(default_factory=list)
    has_docstring: bool = False
    arg_count: int = 0
    is_test: bool = False
    is_async: bool = False


class PythonClass(BaseModel):
    """A Python class extracted from AST."""
    name: str
    file_path: str = ""
    line: int = 0
    bases: list[str] = Field(default_factory=list)
    method_count: int = 0
    has_docstring: bool = False


def _safe_parse_ast(content: str) -> ast.Module | None:
    """Parse Python source into AST, returning None on syntax errors.

    Suppresses ``SyntaxWarning`` (e.g. invalid escape sequences inside scanned
    user repositories) so stderr is not flooded during scans.
    """
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            # Some Windows editors start a file with a byte order mark; Python runs it all the same.
            return ast.parse(content.removeprefix("\ufeff"))
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        # MemoryError is how CPython says that its parser's own stack is full.
        return None


def _cached_ast(ctx: AnalyzerContext, path: str, content: str) -> ast.Module | None:
    """Parse ``content`` at most once per scan, memoised on the AnalyzerContext."""
    cache = ctx._ast_cache
    if path not in cache:
        cache[path] = _safe_parse_ast(content)
    return cache[path]


def _has_docstring(node: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef) -> bool:
    return bool(
        node.body
        and isinstance(node.body[0], ast.Expr)
        and isinstance(node.body[0].value, ast.Constant)
        and isinstance(node.body[0].value.value, str)
    )


def _dotted_name(node: ast.AST) -> str:
    """`router.post` for ``@router.post(...)``. A loop: a planted name can be a thousand parts long."""
    parts: list[str] = []
    for _ in range(100):
        if isinstance(node, ast.Call):
            node = node.func
        elif isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        else:
            break
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def _python_index(
    ctx: AnalyzerContext,
) -> tuple[list[PythonImport], list[PythonFunction], list[PythonClass]]:
    """Imports, functions and classes of every Python file, from one walk per file.

    Each list used to come from its own walk of every tree, and every analyzer
    that asked repeated it: a quarter of one analyzer's time on a large
    repository. The lists are built once per scan and callers get copies.
    """
    cached = ctx._parse_cache.get("index")
    if cached is not None and cached[0] == len(ctx.files):
        return cached[1]  # type: ignore[no-any-return]

    imports: list[PythonImport] = []
    functions: list[PythonFunction] = []
    classes: list[PythonClass] = []
    for path, content in ctx.files.items():
        if not path.endswith(".py"):
            continue
        tree = _cached_ast(ctx, path, content)
        if tree is None:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imports.append(PythonImport(
                        module=alias.name,
                        names=[alias.asname or alias.name],
                        is_from=False,
                        file_path=path,
                        line=node.lineno,
                    ))
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    imports.append(PythonImport(
                        module=node.module,
                        names=[a.name for a in (node.names or [])],
                        is_from=True,
                        file_path=path,
                        line=node.lineno,
                    ))
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                decorators = [name for dec in node.decorator_list if (name := _dotted_name(dec))]
                functions.append(PythonFunction(
                    name=node.name,
                    file_path=path,
                    line=node.lineno,
                    decorators=decorators,
                    has_docstring=_has_docstring(node),
                    arg_count=len(node.args.args),
                    is_test=node.name.startswith("test_") or node.name.startswith("test"),
                    is_async=isinstance(node, ast.AsyncFunctionDef),
                ))
            elif isinstance(node, ast.ClassDef):
                bases = [name for base in node.bases if (name := _dotted_name(base))]
                methods = sum(1 for n in node.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)))
                classes.append(PythonClass(
                    name=node.name,
                    file_path=path,
                    line=node.lineno,
                    bases=bases,
                    method_count=methods,
                    has_docstring=_has_docstring(node),
                ))
    index = (imports, functions, classes)
    ctx._parse_cache["index"] = (len(ctx.files), index)
    return index


def parse_python_imports(ctx: AnalyzerContext) -> list[PythonImport]:
    """Extract all imports from Python files using AST."""
    return list(_python_index(ctx)[0])


def parse_python_functions(ctx: AnalyzerContext) -> list[PythonFunction]:
    """Extract all function/method definitions from Python files using AST."""
    return list(_python_index(ctx)[1])


def parse_python_classes(ctx: AnalyzerContext) -> list[PythonClass]:
    """Extract all class definitions from Python files using AST."""
    return list(_python_index(ctx)[2])


def get_docstring_coverage(ctx: AnalyzerContext) -> tuple[int, int]:
    """Count functions with/without docstrings across all Python files.

    Returns (documented_count, total_count) for non-test, non-private functions.
    """
    fns = parse_python_functions(ctx)
    public_fns = [f for f in fns if not f.is_test and not f.name.startswith("_")]
    documented = sum(1 for f in public_fns if f.has_docstring)
    return documented, len(public_fns)


def get_import_modules(
    ctx: AnalyzerContext, *, include_non_product: bool = False
) -> set[str]:
    """Get top-level imports from runtime code (e.g. 'torch', not 'torch.nn').

    Test fixtures describe other projects; they do not make the repository
    being scanned an AI system or an agent runtime. Callers that specifically
    assess test coverage can opt in with ``include_non_product=True``.
    """
    imports = parse_python_imports(ctx)
    if not include_non_product:
        imports = [imp for imp in imports if not is_test_path(imp.file_path)]
    return {imp.module.split(".")[0] for imp in imports}


# ─── LLM Helpers (optional semantic analysis) ───────────────────────────

_LLM_MAX_INPUT = 4000


class LLMAssessment(BaseModel):
    """Result of LLM-based semantic analysis."""
    score: float = Field(ge=0.0, le=1.0, default=0.5)
    reasoning: str = ""
    findings: list[str] = Field(default_factory=list)
    error: str | None = None


def llm_assess(prompt: str, content: str, max_input: int = _LLM_MAX_INPUT) -> LLMAssessment:
    """Compatibility stub — always defers to host Claude Code / MCP.

    The Claude Max subscription wrapper was removed. Semantic assessment now
    runs in the host Claude Code session (assisted mode, your existing
    subscription) or an MCP client over the scanner tools. Kept so existing
    analyzer call sites keep working without network calls.
    """
    return LLMAssessment(
        error=(
            "Semantic assessment lives in the host Claude Code session "
            "(assisted mode) or an MCP client — no headless bridge."
        )
    )
