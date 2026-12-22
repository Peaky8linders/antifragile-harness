"""Article 50 transparency analyzer — AST/TS use-vs-mention synthetic-content & disclosure detector.

Detects Article 50 transparency conformance deterministically over ``ctx.files``.
Art. 50 is one of the few obligations fully fine-enforceable from **2 Aug 2026**
— the Digital Omnibus deferred the high-risk Annex III regime to 2 Dec 2027 but
left Art. 50 untouched — and the June-2026 Transparency Code of Practice points
implementers at C2PA content credentials and IPTC DigitalSourceType provenance
metadata for the machine-readable marking required by Art. 50(2).

Five transparency obligations are checked over ``ctx.files``:

* **Art. 50(1)** — a natural-person-facing chatbot / assistant must disclose
  it is an AI system (provider).
* **Art. 50(2)** — synthetically generated image/audio/video/text must be
  marked machine-readably (C2PA / watermark / IPTC provenance) — provider,
  including GPAI.
* **Art. 50(3)** — an emotion-recognition / biometric-categorisation system
  must notify the natural persons exposed to it (deployer).
* **Art. 50(4)** — deep-fake / synthetic-media content must be labelled, and
  AI-generated text published to inform the public on matters of public
  interest must be disclosed as artificially generated (deployer).

Grounds to the ``content_transparency`` + ``transparency`` KB dimensions.

**Asymmetric detection (use vs. mention):**
* **Surfaces** (chat / generation / deep-fake / emotion / public-interest text)
  are scanned over code regions (AST callsites with ``include_declarations=False``
  + live single-line string literals, TS/JS lexical tokens, and dependency
  manifests), skipping prose docs, comments, test fixtures, and self-references.
* **Controls** (Art. 50(2) marking, Art. 50(1)/(4) disclosure, Art. 50(3)
  exposure notice) are scanned with a hard gate: executable constructs (excluding
  disabled-literal assignments like ``c2pa_marking = False`` / ``"disabled"``)
  or live, non-deferred single-line string literals in non-test product source
  only. A README mentioning "C2PA on roadmap" or a disabled config flag can
  never manufacture a false pass.
"""

from __future__ import annotations

import ast
import re
from bisect import bisect_left
from collections.abc import Callable
from functools import cached_property
from typing import TypeVar

import structlog
from pydantic import BaseModel, Field

from scanner.analyzers._base import (
    _FIXTURE_FILE_RE,
    AnalyzerContext,
    AnalyzerResult,
    Clauses,
    Finding,
    _cached_ast,
    fold_text,
    may_contain_match,
    required_literals,
)
from scanner.analyzers._js_flow import (
    _MAX_SOURCE_CHARS,
    JS_EXTENSIONS,
    JsString,
    split_strings,
    strip_comments,
)
from scanner.analyzers._model_access import model_access
from scanner.data.role_obligations import ROLE_DEPLOYER, ROLE_PROVIDER

logger = structlog.get_logger(__name__)


# ─── Signal models — reusable seam ───────────────────────────────────────


class Art50Signal(BaseModel):
    """One detected Art. 50 surface or control, with the region that proved it."""

    present: bool = False
    file_path: str = ""
    snippet: str = ""
    line: int = 0  # 0 when it was not looked up


class Art50GenerationSignal(Art50Signal):
    """The synthetic-content generation surface, plus the modalities proven.

    ``modalities`` carries ONLY the modalities that the matched pattern itself
    names (image / audio / video). Vendor patterns (``dall-e``, ``elevenlabs``,
    ``sora``, ``stable-diffusion``) prove the surface but contribute no
    modality because brands are multi-modal.
    """

    modalities: list[str] = Field(default_factory=list)


class Art50Signals(BaseModel):
    """The nine Art. 50 surfaces and controls ``analyze_article_50_transparency`` decides on."""

    chat: Art50Signal
    generation: Art50GenerationSignal
    deepfake: Art50Signal
    emotion: Art50Signal
    ai_text: Art50Signal
    marking: Art50Signal
    disclosure: Art50Signal
    ai_generated_label: Art50Signal
    emotion_notice: Art50Signal


# ─── Surface banks — region-gated; a mention is not a use ────────────────

_CHAT_WORDS = r"\b(chatbot|assistant|conversation(al)?)\b"
_CHAT_PATTERNS = [
    r"chat\.completions|ChatCompletion|messages\.create|responses\.create",
    _CHAT_WORDS,
    r"langchain|llama[-_]?index|llm\.(invoke|chat|complete)",
]

# ``(pattern, modality)`` — modality populated only where every alternative names it.
_GENERATION_PATTERNS: list[tuple[str, str]] = [
    (
        r"generate_image|images?\.generate|images?/generations?|image\.create"
        r"|text[-_]?to[-_]?image",
        "image",
    ),
    (r"\btts\b|text[-_]?to[-_]?speech|speech[-_]?synth", "audio"),
    (r"text[-_]?to[-_]?video|video\.generate", "video"),
    (r"dall[-_ ]?e|stable[-_ ]?diffusion|midjourney|flux\.1|imagen", ""),
    (r"elevenlabs|sora\b|runwayml|runway[-_.]ml", ""),
]

_MANIFESTS = (
    "requirements.txt", "requirements-dev.txt", "pyproject.toml", "pipfile",
    "package.json", "go.mod", "cargo.toml", "gemfile", "build.gradle",
)

_DEEPFAKE_PATTERNS = [
    r"face[-_ ]?swap|faceswap|deep[-_ ]?fake|deepfake",
    r"voice[-_ ]?clon|voice[-_ ]?conversion|speaker[-_ ]?adapt",
    r"lip[-_ ]?sync|wav2lip|sadtalker|\broop\b|reenact",
]

# ─── Control banks — hard-gated (over-fire => false pass => never) ───────

# Art. 50(2) marking CONTROL — executable constructs only (C2PA, SynthID,
# steganographic/invisible watermarks, IPTC DigitalSourceType / content_provenance).
_MARKING_CALLSITE = [
    r"\bc2pa\b|contentcredentials|content_credential",
    r"\bsynthid\b",
    r"imwatermark|invisible[-_]?watermark|blind[-_]?watermark|stegan",
    r"add_watermark|embed_watermark|apply_watermark|sign_manifest",
    r"content_provenance|contentprovenance",
    r"digital[-_]?source[-_]?type|trainedalgorithmicmedia",
]

# Art. 50(1)/50(4) disclosure CONTROL — live copy literals only.
# (pattern, mode): "sentence" = re.search inside literal;
#                  "label"    = re.fullmatch of the whole literal.
_DISCLOSURE_COPY = [
    (r"you\s+are\s+(chatting|talking|interacting|speaking)\s+with\s+an?\s+ai", "sentence"),
    (r"this\s+is\s+an?\s+ai\b(?![-\w])|i(\s+a|')m\s+an?\s+ai|not\s+a\s+human", "sentence"),
    (r"\bai\s+assistant\b|\bautomated\s+assistant\b", "sentence"),
    (r"\s*ai[-\s]?generated\s*", "label"),
]

# Label-mode subset of _DISCLOSURE_COPY for Art. 50(4) ct-3 gating.
_DISCLOSURE_LABEL = [(pattern, mode) for pattern, mode in _DISCLOSURE_COPY if mode == "label"]

# Art. 50(3) emotion-recognition / biometric-categorisation surface.
_EMOTION_BIOMETRIC_PATTERNS = [
    r"emotion[-_ ]?recogni|affect(ive)?[-_ ]?comput|facial[-_ ]?expression|micro[-_ ]?expression",
    r"biometric[-_ ]?categor|\bdeepface\b|fer[-_ ]?2013|ferplus|py[-_ ]?feat|\baffectnet\b",
    r"(emotion|mood|affect)[-_ ]?(from|detect|classif|analy).{0,12}(face|voice|webcam|camera|speech)",
]

# Art. 50(3) exposure notice CONTROL — copy-only (a notice is shown, never called).
_EMO_NOTICE_COPY = [
    (r"you\s+are\s+being\s+(analy[sz]ed|assessed|recorded|scanned)", "sentence"),
]

# Art. 50(4) 2nd limb — AI-generated public-interest text (gated on chat/gen).
_AI_TEXT_PUBLIC_PATTERNS = [
    r"news[-_ ]?(article|story|room|desk|generat)|newsroom|auto[-_ ]?journal|journalism",
    r"press[-_ ]?release",
    r"public[-_ ]?interest[-_ ]?(text|content|article)",
    r"(article|op[-_ ]?ed|editorial)[-_ ]?(generat|writer|bot)",
]

_MAX_FINDINGS = 25
_ROLES = [ROLE_PROVIDER, ROLE_DEPLOYER]

_CODE_EXTS = (".py", *JS_EXTENSIONS)
_DOC_EXTS = (".md", ".mdx", ".rst", ".txt", ".ipynb")

_NON_PRODUCT_SEGMENTS = frozenset({
    "test", "tests", "__tests__", "fixture", "fixtures", "example", "examples",
    "sample", "samples", "doc", "docs", "script", "scripts", "demo", "demos",
    "benchmark", "benchmarks", "node_modules", "dist", "build",
})
# The same test-file names as everywhere else; a private copy here missed
# `.test.mjs` when the other one learned it.
_NON_PRODUCT_FILE_RE = _FIXTURE_FILE_RE

_DEFERRAL_RE = re.compile(
    r"roadmap|out[-\s]of[-\s]scope|not in scope|\bTODO\b|\bFIXME\b|planned|"
    r"not yet|coming soon|future work|we (plan|intend)",
    re.IGNORECASE,
)

_MAX_LITERAL_LEN = 200

# Self-reference guard so scanning this module never self-flags its own pattern banks.
_SELF_SENTINEL = "_MARKING_CALLSITE = ["


def _is_simulation(path: str, content: str = "") -> bool:
    """True when a file depicts another system (test fixture or detector source)."""
    low = path.lower().replace("\\", "/")
    if _SELF_SENTINEL in content:
        return True
    if _NON_PRODUCT_FILE_RE.search(low):
        return True
    return any(
        seg in {"test", "tests", "__tests__", "fixture", "fixtures"}
        for seg in low.split("/")[:-1]
    )


_T = TypeVar("_T")


def _with_literals(rx: re.Pattern[str]) -> tuple[re.Pattern[str], Clauses]:
    """A compiled pattern with the literal text any match of it must contain."""
    return rx, required_literals(rx.pattern, rx.flags)


def _compile_surface(patterns: list[str]) -> list[tuple[re.Pattern[str], Clauses]]:
    """Compile a surface bank, skipping any unusable pattern."""
    compiled: list[tuple[re.Pattern[str], Clauses]] = []
    for pattern in patterns:
        try:
            compiled.append(_with_literals(re.compile(pattern, re.IGNORECASE)))
        except re.error:
            logger.debug("art50_bad_surface_pattern", pattern=pattern)
    return compiled


def _folded(items: list[tuple[int, str]]) -> str:
    """Every token of a file, lower-cased, for the cheap "can this match?" test."""
    return fold_text("\n".join(text for _lineno, text in items))


def _per_scan(ctx: AnalyzerContext, kind: str, path: str, content: str, build: Callable[[], _T]) -> _T:
    """Build a file's derived view once per scan.

    Nine sub-scans each re-parsed and re-tokenised every file: three minutes on
    a 2,600-file repository, nearly all of it repeated work.
    """
    cache = ctx._scratch.setdefault("art50", {})
    hit = cache.get((kind, path))
    if hit is None or hit[0] is not content:
        hit = cache[(kind, path)] = (content, build())
    value: _T = hit[1]
    return value


def _ts_tokens_cached(
    ctx: AnalyzerContext, path: str, content: str
) -> tuple[list[tuple[int, str]], list[tuple[int, str]]]:
    return _per_scan(ctx, "ts", path, content, lambda: _ts_tokens(content))


def _surface(
    ctx: AnalyzerContext, path: str, content: str, executable_only: bool = False
) -> tuple[list[tuple[int, str]], str]:
    """A file's SURFACE regions and their folded text, computed once per scan."""
    def build() -> tuple[list[tuple[int, str]], str]:
        regions = _surface_regions(ctx, path, content, executable_only=executable_only)
        return regions, _folded(regions)

    return _per_scan(ctx, "surface-exec" if executable_only else "surface", path, content, build)


def _control_tokens(
    ctx: AnalyzerContext, path: str, content: str
) -> tuple[list[tuple[int, str]], list[tuple[int, str]], str, str] | None:
    """A file's CONTROL call sites and live copy, or ``None`` when it cannot evidence a control."""
    def build() -> tuple[list[tuple[int, str]], list[tuple[int, str]], str, str] | None:
        if not _is_product_code(path) or _is_simulation(path, content):
            return None
        if path.lower().endswith(".py"):
            tree = _cached_ast(ctx, path, content)
            if tree is None:
                return None
            calls, copy = _py_callsites(tree), _py_copy(tree)
        else:
            calls, copy = _ts_tokens_cached(ctx, path, content)
        return calls, copy, _folded(calls), _folded(copy)

    return _per_scan(ctx, "control", path, content, build)


def _surface_regions(
    ctx: AnalyzerContext, path: str, content: str, *, executable_only: bool = False
) -> list[tuple[int, str]]:
    """The regions of ``path`` a SURFACE scan may read. Empty = not scannable.

    ``executable_only`` leaves out the visible copy of TS/JS files. Emotion
    recognition, deep fakes and AI-written news are things products write
    *about*: a compliance dashboard whose pages explain Art. 50(3) is not an
    emotion-recognition system. Those surfaces need a call, an import or a
    dependency. A chat or generation surface in a front end is often only
    visible as copy and a route string, so those scans keep reading it.
    """
    low = path.lower().replace("\\", "/")
    if _is_simulation(path, content):
        return []
    # Check dependency manifests BEFORE the doc-extension skip (requirements.txt!).
    if low.rsplit("/", 1)[-1] in _MANIFESTS:
        return list(enumerate(content.splitlines(), start=1))
    if low.endswith(_DOC_EXTS):
        return []
    if low.endswith(".py"):
        tree = _cached_ast(ctx, path, content)
        if tree is None:
            return []
        # A string assigned to a KB label, detector regex, or schema field is
        # only a mention. Runtime calls/imports prove an actual surface; visible
        # disclosure copy is checked separately by the control scan.
        return _py_callsites(tree, include_declarations=False)
    if low.endswith(JS_EXTENSIONS):
        calls, copy = _ts_tokens_cached(ctx, path, content)
        return calls if executable_only else calls + copy
    return []


def _scan_generation(ctx: AnalyzerContext) -> tuple[bool, str, str, list[str]]:
    """SURFACE scan for synthetic-content generation — modality-aware."""
    compiled: list[tuple[re.Pattern[str], Clauses, str]] = []
    for pattern, modality in _GENERATION_PATTERNS:
        for rx, literals in _compile_surface([pattern]):
            compiled.append((rx, literals, modality))

    present, hit_file, hit_snippet = False, "", ""
    modalities: list[str] = []
    for path, content in ctx.files.items():
        regions, folded = _surface(ctx, path, content)
        if not regions:
            continue
        for rx, literals, modality in compiled:
            if not may_contain_match(literals, folded):
                continue
            for _lineno, text in regions:
                if rx.search(text):
                    if not present:
                        present, hit_file = True, path
                        hit_snippet = text.strip()[:200]
                    if modality and modality not in modalities:
                        modalities.append(modality)
                    break
    return present, hit_file, hit_snippet, modalities


def _scan_first(
    ctx: AnalyzerContext, patterns: list[str], *, executable_only: bool = False
) -> tuple[bool, str, str]:
    """SURFACE scan. Return (matched?, file_path, matched_snippet) for the first hit."""
    compiled = _compile_surface(patterns)
    for path, content in ctx.files.items():
        regions, folded = _surface(ctx, path, content, executable_only)
        if not regions:
            continue
        for rx, literals in compiled:
            if not may_contain_match(literals, folded):
                continue
            for _lineno, text in regions:
                if rx.search(text):
                    return True, path, text.strip()[:200]
    return False, "", ""


def _scan_chat(ctx: AnalyzerContext) -> tuple[bool, str, str, int]:
    """SURFACE scan for a chat: (found?, file, evidence, line). A TS/JS match is read in its place before it counts."""
    compiled = _compile_surface(_CHAT_PATTERNS)
    for path, content in ctx.files.items():
        regions, folded = _surface(ctx, path, content)
        live = [rx for rx, literals in compiled if may_contain_match(literals, folded)]
        if not regions or not live:
            continue
        reader = None
        if path.lower().endswith(JS_EXTENSIONS) and len(content) <= _MAX_SOURCE_CHARS:
            reader = _TsChatReader(content)  # a larger file is a bundle: its matches count as they are
        for rx in live:
            if reader:
                hit = reader.first(rx)
            else:
                hit = next((text for _lineno, text in regions if rx.search(text)), None)
            if hit:
                return True, path, hit.strip()[:200], 0
    # No name we know: ask whether the code converses with a model all the same.
    for chat in model_access(ctx).chats:
        if not _is_simulation(chat.path, ctx.files.get(chat.path, "")):
            return True, chat.path, chat.evidence, chat.line
    return False, "", "", 0


# A string that is itself code: an example in documentation or in fix advice.
# It has to start with code. A prompt that mentions a call ("You are a helpful
# assistant. Use search({ query })") is not an example.
_CODE_EXAMPLE_RE = re.compile(
    r"\s*(?:(?:export\s+)?(?:const|let|var)\s+(?:[\w$]+\s*[:=]|[{\[])"
    r"|import\s[^'\"]{1,200}\sfrom\s*['\"]"
    r"|(?:return\s+)?(?:await\s+)?[\w$]+(?:\.[\w$]+)*\(\s*\{"
    r"|(?:return\s+)?(?:await\s+)?[\w$]+(?:\.[\w$]+)+\()"
)
# A bare value (not a route) next to `===`, or after `case`.
_BARE_VALUE_RE = re.compile(r"[\w:.-]{1,60}")
_COMPARED_BEFORE_RE = re.compile(r"(?:[=!]=|\bcase)\s*$")
_COMPARED_AFTER_RE = re.compile(r"\s*[=!]==?")
_LOADS_MODULE_RE = re.compile(r"\b(?:require\s*\(|import\s*\(?)\s*$")
_NAMES_AN_AI_RE = re.compile(
    r"\b(?:chatbot|assistant|llm|bot|you\s+are|you're)\b|(?<![-/@\w])ai(?![/\w])", re.IGNORECASE
)
_SENTENCE_WORDS = 5  # "Start a new conversation" is a label
_DRAWS_A_SCREEN_RE = re.compile(
    r"</[A-Za-z>]|/>|\b(?:innerHTML|insertAdjacentHTML|createElement|appendChild)\b"
    r"|\bdocument\.(?:querySelector|getElement|body)"
)
_TALKS_TO_A_MODEL_RE = re.compile(
    r"(?:\bfrom|\bimport|\brequire\s*\(|\bimport\s*\()\s*['\"](?:"
    r"ai|openai|ollama|cohere-ai|groq-sdk|langchain|llamaindex|@anthropic-ai/sdk|@azure/openai"
    r"|@google/genai|@google/generative-ai|@huggingface/inference|@aws-sdk/client-bedrock-runtime"
    r"|@(?:ai-sdk|langchain|mistralai|openrouter)/[\w./-]+"
    r")(?:/[\w./-]+)?['\"]|/chat/completions\b|/v1/messages\b"
)


class _TsChatReader:
    """Tells a chat in a TS/JS file from code that only mentions one.

    The name of a model API (``llm.chat``, ``langchain``) counts where the code
    calls or loads it, not inside a string or a regular expression. The words
    (``assistant``, ``conversation``) also count in strings and JSX text, since
    a front-end chat is often visible only there, with these exceptions:

    * the string is itself code, such as an example in fix advice;
    * the string is a value being compared (``data.role === "assistant"``), or a
      sentence that says "conversation" and names no AI. Transcript readers and
      usage tips have both. They still count in a file that draws a screen or
      talks to a model, where they are part of a chat.
    """

    def __init__(self, content: str) -> None:
        self._source = strip_comments(content)
        self._code, strings = split_strings(self._source)
        self._calls, self._copy = _ts_tokens_at(content)
        self._strings = sorted(strings, key=lambda string: string.start)
        self._starts = [string.start for string in self._strings]
        self._outer: list[int] = []  # for each string, the template whose `${...}` it stands in
        open_strings: list[int] = []
        for index, string in enumerate(self._strings):
            while open_strings and self._strings[open_strings[-1]].end <= string.start:
                open_strings.pop()
            self._outer.append(open_strings[-1] if open_strings else -1)
            open_strings.append(index)

    def first(self, rx: re.Pattern[str]) -> str | None:
        """The first token matching ``rx`` that is a chat."""
        words = rx.pattern == _CHAT_WORDS
        for at, token in self._calls:
            if rx.search(token) and (self._code[at] != " " or (words and self._is_shown(at, token))):
                return token
        for at, token in self._copy:
            if rx.search(token) and (self._is_shown(at, token) if words else self._is_loaded(at)):
                return token
        return None

    def _string_at(self, at: int) -> int:
        """Index of the innermost string around ``at``; -1 in code and JSX text."""
        index = bisect_left(self._starts, at) - 1
        while index >= 0 and self._strings[index].end <= at:
            index = self._outer[index]
        return index

    def _is_loaded(self, at: int) -> bool:
        index = self._string_at(at)
        if index < 0:
            return False
        start = self._strings[index].start
        return bool(_LOADS_MODULE_RE.search(self._code, max(0, start - 20), start))

    def _is_shown(self, at: int, token: str) -> bool:
        if self._source[at] == " ":
            return False  # inside a regular expression
        index = self._string_at(at)
        if index >= 0:
            string = self._strings[index]
            if _CODE_EXAMPLE_RE.match(string.text, 0, _MAX_LITERAL_LEN):
                return False
            if self._is_compared(string):
                return self._in_a_chat
            if len(string.text) <= _MAX_LITERAL_LEN and "\n" not in string.text:
                token = string.text  # the token can be a part of it, cut at an apostrophe
        # A sentence that says "conversation" in passing, with no AI in it.
        aside = len(token.split()) >= _SENTENCE_WORDS and not _NAMES_AN_AI_RE.search(token)
        return not aside or self._in_a_chat

    def _is_compared(self, string: JsString) -> bool:
        return bool(_BARE_VALUE_RE.fullmatch(string.text)) and bool(
            _COMPARED_BEFORE_RE.search(self._code, max(0, string.start - 20), string.start)
            or _COMPARED_AFTER_RE.match(self._code, string.end)
        )

    @cached_property
    def _in_a_chat(self) -> bool:
        """The file draws a screen or talks to a model."""
        return bool(_DRAWS_A_SCREEN_RE.search(self._source) or _TALKS_TO_A_MODEL_RE.search(self._source))


def _is_product_code(path: str) -> bool:
    """A control may only be evidenced from non-test product source."""
    low = path.lower().replace("\\", "/")
    if not low.endswith(_CODE_EXTS):
        return False
    if _NON_PRODUCT_FILE_RE.search(low):
        return False
    return not any(seg in _NON_PRODUCT_SEGMENTS for seg in low.split("/")[:-1])


def _dotted(node: ast.AST) -> str:
    """Flatten a Name/Attribute/Call target to its dotted identifier."""
    parts: list[str] = []
    for _ in range(200):  # steps, not parts: a planted chain of calls can be thousands long
        if isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        elif isinstance(node, ast.Call):
            node = node.func
        else:
            break
    return ".".join([node.id if isinstance(node, ast.Name) else "", *reversed(parts)])


_DISABLED_LITERALS = frozenset({
    False, None, "", "disabled", "false", "off", "none", "absent",
    "n/a", "not_applicable", "no", "unmarked",
})


def _is_disabled_ast_value(val: ast.AST | None) -> bool:
    """True when an assigned value explicitly turns off or disables a control."""
    if val is None:
        return False
    if isinstance(val, ast.Constant):
        if val.value in _DISABLED_LITERALS:
            return True
        if isinstance(val.value, str) and val.value.strip().lower() in _DISABLED_LITERALS:
            return True
    elif isinstance(val, ast.UnaryOp) and isinstance(val.op, ast.Not):
        return True
    return False


def _py_callsites(
    tree: ast.Module, *, include_declarations: bool = True
) -> list[tuple[int, str]]:
    """(lineno, identifier) for executable constructs only.

    ``include_declarations=False`` is passed by SURFACE scans so schema field
    declarations (e.g. ``biometric_categorisation: bool = False``) do not raise
    phantom surfaces. CONTROLS keep ``include_declarations=True`` while still
    excluding explicitly disabled assignments via :func:`_is_disabled_ast_value`.
    """
    return [
        (ln, s) for ln, s, declaration in _py_tokens(tree)[0]
        if s and (include_declarations or not declaration)
    ]


def _py_copy(tree: ast.Module) -> list[tuple[int, str]]:
    """(lineno, text) for live, short, single-line string literals only."""
    return list(_py_tokens(tree)[1])


def _py_tokens(tree: ast.Module) -> tuple[list[tuple[int, str, bool]], list[tuple[int, str]]]:
    """One walk of a module: ``(lineno, identifier, is_declaration)`` call sites and live copy.

    The call sites and the copy used to be collected by three separate walks
    of every tree; the walk is the expensive part. The result is kept on the
    tree, which lives exactly as long as the scan's AST cache.
    """
    cached = getattr(tree, "_art50_tokens", None)
    if cached is not None:
        return cached  # type: ignore[no-any-return]

    calls: list[tuple[int, str, bool]] = []
    copy: list[tuple[int, str]] = []

    def take(v: ast.AST | None) -> None:
        if (
            isinstance(v, ast.Constant)
            and isinstance(v.value, str)
            and "\n" not in v.value
            and len(v.value) <= _MAX_LITERAL_LEN
        ):
            copy.append((v.lineno, v.value))

    for n in ast.walk(tree):
        # Executable constructs (the same branch order the two scans always used).
        if isinstance(n, ast.Import):
            calls += [(n.lineno, a.name, False) for a in n.names]
        elif isinstance(n, ast.ImportFrom):
            calls.append((n.lineno, n.module or "", False))
            calls += [(n.lineno, a.name, False) for a in n.names]
        elif isinstance(n, ast.Call):
            calls.append((n.lineno, _dotted(n.func), False))
        elif isinstance(n, ast.Attribute):
            # Reading an attribute names something; it does not do it. A
            # compliance tool whose code reads `Trigger.EMOTION_RECOGNITION` and
            # `context.biometric_categorisation` was reported as an emotion-
            # recognition system. A *called* attribute is already recorded by its
            # Call, with the full dotted name, so nothing executable is lost:
            # controls may cite a bare attribute, surfaces may not.
            calls.append((n.lineno, n.attr, True))
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            calls.append((n.lineno, n.name, False))
            calls += [(n.lineno, _dotted(d), False) for d in n.decorator_list]
        elif isinstance(n, ast.Assign):
            if not _is_disabled_ast_value(n.value):
                calls += [(n.lineno, _dotted(t), True) for t in n.targets]
        elif isinstance(n, ast.AnnAssign):
            if not _is_disabled_ast_value(n.value):
                calls.append((n.lineno, _dotted(n.target), True))

        # Live string literals.
        if isinstance(n, (ast.Assign, ast.AnnAssign, ast.Return)):
            take(n.value)
        elif isinstance(n, ast.Call):
            for a in n.args:
                take(a)
            for kw in n.keywords:
                take(kw.value)

    result = (calls, copy)
    tree._art50_tokens = result  # type: ignore[attr-defined]
    return result


_NEWLINE_RE = re.compile("\n")
_TS_COMMENT_RE = re.compile(r"//[^\n]*|/\*")
_TS_CALLSITE_RE = re.compile(
    # Names are bounded: every `a` of a line of `a.a.a.` starts a name that runs to its end.
    r"\b([A-Za-z_$][\w$.]{0,200})\s*\(|from\s+['\"]([^'\"]+)['\"]|require\(\s*['\"]([^'\"]+)['\"]"
    r"|<([A-Z][\w]{0,200})|\b(?:const|let|var|function|class)\s+([A-Za-z_$][\w$]{0,200})"
)
_TS_COPY_RE = re.compile(r"['\"`]([^'\"`\n]{1,200})['\"`]|>([^<>{}\n]{4,200})<")


def _ts_tokens(content: str) -> tuple[list[tuple[int, str]], list[tuple[int, str]]]:
    """Lexical TS/JS tokeniser stripping comments first. Returns (callsites, copy)."""
    # Offsets of every newline: the line of a match is one bisect away, where
    # counting newlines from the top of the file for each token was quadratic
    # (30 of this analyzer's 47 seconds on one repository).
    newlines = [m.start() for m in _NEWLINE_RE.finditer(content)]
    calls, copy = _ts_tokens_at(content)
    return (
        [(bisect_left(newlines, at) + 1, tok) for at, tok in calls],
        [(bisect_left(newlines, at) + 1, tok) for at, tok in copy],
    )


def _without_ts_comments(content: str) -> str:
    """``content`` with comments blanked. An unclosed ``/*`` (a glob such as ``"/api/*"``) is text."""
    out: list[str] = []
    done = position = 0
    last_close = content.rfind("*/")
    while (opened := _TS_COMMENT_RE.search(content, position)) is not None:
        start, end = opened.span()
        if opened.group(0) == "/*":
            if last_close < end:
                position = end
                continue
            end = content.index("*/", end) + 2
        out += (content[done:start], " " * (end - start))
        done = position = end
    out.append(content[done:])
    return "".join(out)


def _ts_tokens_at(content: str) -> tuple[list[tuple[int, str]], list[tuple[int, str]]]:
    """The same call sites and copy, each with its offset in ``content``."""
    stripped = _without_ts_comments(content)
    calls: list[tuple[int, str]] = []
    copy: list[tuple[int, str]] = []
    for m in _TS_CALLSITE_RE.finditer(stripped):
        if m.group(5):
            after = stripped[m.end():m.end() + 60]
            if re.match(
                r"^\s*(?::\s*[\w<>[\]]+\s*)?=\s*(?:false|null|undefined|['\"](?:disabled|none|off|false|n/a)['\"])",
                after,
                re.IGNORECASE,
            ):
                continue
        tok = next((g for g in m.groups() if g), "")
        if tok:
            calls.append((m.start(), tok))
    for m in _TS_COPY_RE.finditer(stripped):
        tok = m.group(1) or m.group(2) or ""
        if tok.strip():
            copy.append((m.end() - 1 - len(tok.lstrip()), tok.strip()))
    return calls, copy


def _scan_control(
    ctx: AnalyzerContext,
    callsite_patterns: list[str],
    copy_patterns: list[tuple[str, str]],
) -> tuple[bool, str, str]:
    """CONTROL scan — hard-gated: product code -> not simulation -> executable/live -> not deferred."""
    compiled_calls = [_with_literals(re.compile(p, re.IGNORECASE)) for p in callsite_patterns]
    compiled_copy = [
        (*_with_literals(re.compile(p, re.IGNORECASE)), mode) for p, mode in copy_patterns
    ]

    for path, content in ctx.files.items():
        tokens = _control_tokens(ctx, path, content)
        if tokens is None:
            continue
        calls, copy, folded_calls, folded_copy = tokens

        # A pattern whose required text is nowhere in the file's tokens cannot
        # match any of them; dropping it here changes no result.
        live_calls = [rx for rx, literals in compiled_calls if may_contain_match(literals, folded_calls)]
        if live_calls:
            for _ln, tok in calls:
                if any(rx.search(tok) for rx in live_calls):
                    return True, path, tok[:200]
        live_copy = [
            (rx, mode) for rx, literals, mode in compiled_copy if may_contain_match(literals, folded_copy)
        ]
        if not live_copy:
            continue
        for _ln, lit in copy:
            if _DEFERRAL_RE.search(lit):
                continue
            for rx, mode in live_copy:
                hit = rx.fullmatch(lit) if mode == "label" else rx.search(lit)
                if hit:
                    return True, path, lit[:200]
    return False, "", ""


def detect_art50_signals(ctx: AnalyzerContext) -> Art50Signals:
    """Detect the Art. 50 surfaces and hard-gated controls over ``ctx.files``."""
    has_chat, chat_file, chat_line, chat_line_number = _scan_chat(ctx)
    has_gen, gen_file, gen_line, gen_modalities = _scan_generation(ctx)
    has_deepfake, df_file, df_line = _scan_first(ctx, _DEEPFAKE_PATTERNS, executable_only=True)
    has_emotion, emo_file, emo_line = _scan_first(ctx, _EMOTION_BIOMETRIC_PATTERNS, executable_only=True)
    has_ai_text, txt_file, txt_line = _scan_first(ctx, _AI_TEXT_PUBLIC_PATTERNS, executable_only=True)

    has_marking, mark_file, mark_line = _scan_control(ctx, _MARKING_CALLSITE, [])
    has_disclosure, disc_file, disc_line = _scan_control(ctx, [], _DISCLOSURE_COPY)
    has_ai_label, lab_file, lab_line = _scan_control(ctx, [], _DISCLOSURE_LABEL)
    has_emo_notice, emon_file, emon_line = _scan_control(ctx, [], _EMO_NOTICE_COPY)

    return Art50Signals(
        chat=Art50Signal(present=has_chat, file_path=chat_file, snippet=chat_line, line=chat_line_number),
        generation=Art50GenerationSignal(
            present=has_gen, file_path=gen_file, snippet=gen_line,
            modalities=gen_modalities,
        ),
        deepfake=Art50Signal(present=has_deepfake, file_path=df_file, snippet=df_line),
        emotion=Art50Signal(present=has_emotion, file_path=emo_file, snippet=emo_line),
        ai_text=Art50Signal(present=has_ai_text, file_path=txt_file, snippet=txt_line),
        marking=Art50Signal(present=has_marking, file_path=mark_file, snippet=mark_line),
        disclosure=Art50Signal(
            present=has_disclosure, file_path=disc_file, snippet=disc_line
        ),
        ai_generated_label=Art50Signal(
            present=has_ai_label, file_path=lab_file, snippet=lab_line
        ),
        emotion_notice=Art50Signal(
            present=has_emo_notice, file_path=emon_file, snippet=emon_line
        ),
    )


def analyze_article_50_transparency(ctx: AnalyzerContext) -> AnalyzerResult:
    """Detect Art. 50 transparency gaps (chatbot disclosure, synthetic marking,
    emotion/biometric notice, deep-fake / AI-text labelling).

    Detection is aggregate across the repo: a surface is a gap only when no
    hard-gated control is present anywhere. With no surface at all the analyzer
    returns a neutral high score and no findings so a backend-only repo is not
    falsely flagged.
    """
    findings: list[Finding] = []

    signals = detect_art50_signals(ctx)
    has_chat, chat_file, chat_line = (
        signals.chat.present, signals.chat.file_path, signals.chat.snippet
    )
    has_gen, gen_file, gen_line = (
        signals.generation.present, signals.generation.file_path,
        signals.generation.snippet,
    )
    has_deepfake, df_file, df_line = (
        signals.deepfake.present, signals.deepfake.file_path, signals.deepfake.snippet
    )
    has_emotion, emo_file, emo_line = (
        signals.emotion.present, signals.emotion.file_path, signals.emotion.snippet
    )
    has_ai_text, txt_file, txt_line = (
        signals.ai_text.present, signals.ai_text.file_path, signals.ai_text.snippet
    )
    has_marking, mark_file, mark_line = (
        signals.marking.present, signals.marking.file_path, signals.marking.snippet
    )
    has_disclosure, disc_file, disc_line = (
        signals.disclosure.present, signals.disclosure.file_path,
        signals.disclosure.snippet,
    )
    has_ai_label = signals.ai_generated_label.present
    has_emo_notice, emon_file, emon_line = (
        signals.emotion_notice.present, signals.emotion_notice.file_path,
        signals.emotion_notice.snippet,
    )

    # A CONTROL is not a SURFACE — never let a mention of C2PA declare a surface.
    surface = has_chat or has_gen or has_deepfake or has_emotion or has_ai_text
    surface_files: set[str] = {
        f for f in (chat_file, gen_file, df_file, emo_file, txt_file) if f
    }

    if not surface:
        return AnalyzerResult(
            analyzer_id="article_50_transparency",
            label="Art. 50 Transparency",
            findings=[],
            score=80.0,
            file_count=0,
            graph_node_type="control",
            graph_icon="🏷",
            connected_categories=["documentation", "human_oversight"],
            metadata={"modalities": []},
        )

    # Art. 50(1) — conversational AI with no AI-interaction disclosure.
    if has_chat and not has_disclosure:
        findings.append(Finding(
            id="art50-no-ai-disclosure",
            category="article_50_transparency",
            title="Conversational AI surface with no Art. 50(1) AI-interaction disclosure",
            description=(
                "A chatbot / assistant surface interacts with natural persons but no "
                "disclosure that they are dealing with an AI system was found in the "
                "Python/TypeScript sources. Art. 50(1) requires the AI-interaction "
                "disclosure at first contact (enforceable 2 Aug 2026). Add a clear "
                "'you are interacting with an AI' notice. (A disclosure that lives only "
                "in an i18n/locale file or a Markdown template is not scanned.)"
            ),
            file_path=chat_file, confidence=0.6,
            compliance_impact="gap",
            compliance_dimensions=["content_transparency", "transparency"],
            evidence_snippet=chat_line, line_number=signals.chat.line or None,
            kb_question_ids=["tr-1", "ct-6"], suggested_answer="no",
            article_paragraphs=["50(1)"],
            matched_pattern="art50_no_ai_disclosure",
            applicable_roles=_ROLES,
        ))

    # Art. 50(2) — synthetic content generated with no machine-readable marking.
    if has_gen and not has_marking:
        findings.append(Finding(
            id="art50-unmarked-synthetic",
            category="article_50_transparency",
            title="Synthetic content generated with no Art. 50(2) machine-readable marking",
            description=(
                "Code generates synthetic image/audio/video/text but no C2PA / watermark "
                "/ IPTC provenance marking of the output was found. Art. 50(2) requires "
                "machine-readable marking (the June-2026 Transparency Code of Practice "
                "points at C2PA content credentials). Embed a robust, interoperable mark "
                "on the generated output."
            ),
            file_path=gen_file, confidence=0.6,
            compliance_impact="gap",
            compliance_dimensions=["content_transparency"],
            evidence_snippet=gen_line,
            kb_question_ids=["ct-1", "ct-2"], suggested_answer="no",
            article_paragraphs=["50(2)"],
            matched_pattern="art50_unmarked_synthetic",
            applicable_roles=_ROLES,
        ))

    # Art. 50(4) — deep-fake / synthetic media with no disclosure label.
    if has_deepfake and not (has_marking or has_disclosure):
        findings.append(Finding(
            id="art50-unlabelled-deepfake",
            category="article_50_transparency",
            title="Deep-fake / synthetic-media surface with no Art. 50(4) disclosure label",
            description=(
                "A face-swap / voice-clone / synthetic-media surface was found with no "
                "'AI-generated' label or provenance marking. Art. 50(4) requires deep-fake "
                "content to be disclosed as artificially generated or manipulated. Add a "
                "visible label and a machine-readable mark to the output."
            ),
            file_path=df_file, confidence=0.65,
            compliance_impact="gap",
            compliance_dimensions=["content_transparency"],
            evidence_snippet=df_line,
            kb_question_ids=["ct-3"], suggested_answer="no",
            article_paragraphs=["50(4)"],
            matched_pattern="art50_unlabelled_deepfake",
            applicable_roles=_ROLES,
        ))

    # Art. 50(3) — emotion recognition / biometric categorisation with no exposure notice.
    if has_emotion and not has_emo_notice:
        findings.append(Finding(
            id="art50-emotion-no-notice",
            category="article_50_transparency",
            title="Emotion / biometric-categorisation surface with no Art. 50(3) exposure notice",
            description=(
                "An emotion-recognition or biometric-categorisation surface was found with "
                "no notice informing exposed persons that the system operates on them. "
                "Art. 50(3) requires deployers to inform the natural persons exposed "
                "(enforceable 2 Aug 2026), and the biometric processing must have a GDPR "
                "lawful basis. Add a clear exposure notice at the point of capture."
            ),
            file_path=emo_file, confidence=0.6,
            compliance_impact="gap",
            compliance_dimensions=["content_transparency"],
            evidence_snippet=emo_line,
            kb_question_ids=["ct-5"], suggested_answer="no",
            article_paragraphs=["50(3)"],
            matched_pattern="art50_emotion_no_notice",
            applicable_roles=[ROLE_DEPLOYER],
        ))

    # Art. 50(4), 2nd limb — AI-generated public-interest text with no disclosure.
    if has_ai_text and (has_chat or has_gen) and not (has_marking or has_disclosure):
        findings.append(Finding(
            id="art50-unlabelled-ai-text",
            category="article_50_transparency",
            title="AI-generated public-interest text with no Art. 50(4) disclosure",
            description=(
                "A news / press / public-interest text surface is paired with an LLM or "
                "generation surface but no 'AI-generated' disclosure was found. Art. 50(4) "
                "requires text published to inform the public on matters of public interest "
                "to be disclosed as artificially generated or manipulated, unless it "
                "underwent human review with editorial responsibility. Add the disclosure "
                "or record the editorial-review exception."
            ),
            file_path=txt_file, confidence=0.5,
            compliance_impact="gap",
            compliance_dimensions=["content_transparency"],
            evidence_snippet=txt_line,
            kb_question_ids=["ct-4"], suggested_answer="no",
            article_paragraphs=["50(4)"],
            matched_pattern="art50_unlabelled_ai_text",
            applicable_roles=[ROLE_DEPLOYER],
        ))

    # Positives — a control is only creditable against a surface it can mark.
    if has_marking and (has_gen or has_deepfake):
        findings.append(Finding(
            id="art50-marking-present",
            category="article_50_transparency",
            title="Machine-readable synthetic-content marking present (C2PA / watermark / IPTC)",
            description=(
                "C2PA / watermark / IPTC provenance marking of generated content was found — "
                "the Art. 50(2) machine-readable-marking obligation is being addressed."
            ),
            file_path=mark_file, confidence=0.65,
            compliance_impact="positive",
            compliance_dimensions=["content_transparency"],
            evidence_snippet=mark_line,
            kb_question_ids=["ct-1", "ct-2"], suggested_answer="yes",
            article_paragraphs=["50(2)"],
            matched_pattern="art50_marking_present",
        ))
    if has_disclosure and (has_chat or has_gen or has_deepfake or has_ai_text):
        findings.append(Finding(
            id="art50-disclosure-present",
            category="article_50_transparency",
            title="Explicit AI-interaction / AI-generated disclosure present",
            description=(
                "An explicit AI-interaction or AI-generated disclosure string was found — "
                "the Art. 50(1)/50(4) disclosure obligation is being addressed."
            ),
            file_path=disc_file, confidence=0.6,
            compliance_impact="positive",
            compliance_dimensions=["content_transparency", "transparency"],
            evidence_snippet=disc_line,
            kb_question_ids=(
                ["tr-1"] + (["ct-3"] if (has_deepfake and has_ai_label) else [])
            ),
            suggested_answer="yes",
            article_paragraphs=["50(1)"],
            matched_pattern="art50_disclosure_present",
        ))
    if has_emotion and has_emo_notice:
        findings.append(Finding(
            id="art50-emotion-notice-present",
            category="article_50_transparency",
            title="Emotion / biometric exposure notice present (Art. 50(3))",
            description=(
                "An emotion-recognition / biometric-categorisation exposure notice was "
                "found alongside the analysis surface — the Art. 50(3) obligation to "
                "inform exposed persons is being addressed."
            ),
            file_path=emon_file, confidence=0.6,
            compliance_impact="positive",
            compliance_dimensions=["content_transparency"],
            evidence_snippet=emon_line,
            kb_question_ids=["ct-5"], suggested_answer="yes",
            article_paragraphs=["50(3)"],
            matched_pattern="art50_emotion_notice_present",
            applicable_roles=[ROLE_DEPLOYER],
        ))

    findings = findings[:_MAX_FINDINGS]

    gaps = [f for f in findings if f.compliance_impact == "gap"]
    pos = [f for f in findings if f.compliance_impact == "positive"]
    if gaps and not pos:
        score = max(15.0, 50.0 - len(gaps) * 20)
    elif gaps and pos:
        score = max(35.0, 65.0 - len(gaps) * 15 + len(pos) * 5)
    elif pos:
        score = min(95.0, 80.0 + len(pos) * 5)
    else:
        score = 75.0

    score = max(0.0, min(100.0, score))
    return AnalyzerResult(
        analyzer_id="article_50_transparency",
        label="Art. 50 Transparency",
        findings=findings,
        score=round(score, 1),
        file_count=len(surface_files),
        graph_node_type="control",
        graph_icon="🏷",
        connected_categories=["documentation", "human_oversight"],
        metadata={"modalities": signals.generation.modalities},
    )
