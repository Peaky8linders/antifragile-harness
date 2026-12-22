"""The fast search helpers must return exactly what the plain per-line loop returns.

A scan of a 37 MB repository (legit-ai, December 2026) took fifteen minutes:
every detector pattern ran the regex engine on every line of every file. The
helpers now read the literal text a pattern requires, find the lines that
contain it with substring search, and run the regex only there. That is only
acceptable if no result changes, so each test here compares the fast path with
the plain loop it replaced, over every pattern the analyzers actually use.

One difference is on purpose. A line longer than ``_LONG_LINE`` is matched in
windows, because one such line could hold a scan for hours. The second half of
this file says what that keeps and what it gives up.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

import pytest

from scanner.analyzers import _base, run_all_analyzers
from scanner.analyzers._base import (
    AnalyzerContext,
    _Corpus,
    fold_text,
    may_contain_match,
    product_files,
    required_literals,
    search_code_files,
    search_files,
    search_files_with_lines,
)
from scanner.analyzers.article_50_transparency import _ts_tokens
from scanner.orchestrator import build_analyzer_context

REPO = Path(__file__).resolve().parents[1]

# ─── The plain loops the helpers replaced, kept here as the specification ────


def _plain_search_files(ctx, pattern, flags=re.IGNORECASE, include_non_product=False):
    try:
        compiled = re.compile(pattern, flags)
    except re.error:
        return []
    results = []
    items = ctx.files.items() if include_non_product else product_files(ctx)
    for path, content in items:
        for line in content.split("\n"):
            if compiled.search(line):
                results.append((path, line.strip()[:200]))
                break
    return results


def _plain_search_files_with_lines(ctx, pattern, flags=re.IGNORECASE, max_matches_per_file=5):
    try:
        compiled = re.compile(pattern, flags)
    except re.error:
        return []
    results = []
    for path, content in product_files(ctx):
        per_file = 0
        file_lines = content.split("\n")
        for idx, line in enumerate(file_lines):
            if compiled.search(line):
                ctx_line = line.strip()
                if len(ctx_line) < 150 and idx + 1 < len(file_lines):
                    nxt = file_lines[idx + 1].strip()
                    if nxt and len(ctx_line) + 1 + len(nxt) <= 200:
                        ctx_line = ctx_line + " " + nxt
                results.append((path, idx + 1, ctx_line[:200], pattern))
                per_file += 1
                if per_file >= max_matches_per_file:
                    break
    return results


def _plain_search_code_files(ctx, pattern, flags=re.IGNORECASE, include_non_product=False):
    try:
        compiled = re.compile(pattern, flags)
    except re.error:
        return []
    effective_mask = '"' not in pattern and "'" not in pattern
    results = []
    items = ctx.files.items() if include_non_product else product_files(ctx)
    for path, content in items:
        if Path(path).suffix.lower() not in _base._CODE_EXTENSIONS:
            continue
        for _no, raw_line, probe in _base._preprocessed_code_lines(ctx, path, content, effective_mask):
            if compiled.search(probe):
                results.append((path, raw_line.strip()[:200]))
                break
    return results


# ─── A corpus with the traps in it ──────────────────────────────────────────

TRICKY_FILES = {
    "app/main.py": (
        '"""Service entry point."""\n'
        "import torch\n"
        "from openai import OpenAI\n"
        "\n"
        "client = OpenAI()\n"
        'MODEL = "gpt-4o-mini"  # the model name\n'
        "model = torch.load('weights.pt')\n"
        "def route_request(model, capability):\n"
        "    return model if capability else None\n"
    ),
    # A match must sit on one line: `foo` then `bar` on the next line is not one.
    "app/split.py": "value = foo\nbar = 1\nfoo  bar\nlast = foo",
    "app/crlf.py": "import torch\r\nmodel = torch.load('m.pt')\r\nprint(model)\r\n",
    "app/unicode.py": "# — dashes and \U0001f916 robots before the hit\nſecret = 1\nkelvin = 'K'\nınput = 2\nİNPUT = 3\n",
    "app/empty.py": "",
    "app/blank.py": "\n\n\n",
    "app/noeol.ts": "// comment only\nconst client = new OpenAI(); // trailing\nexport function POST() {}",
    "app/lookahead.txt": "1\n x\n2 y\nfoo\nbarfoo\n",
    "docs/notes.md": "# Notes\n\nWe import torch here in prose.\nThe model and its capability matter.\n",
    "tests/test_fixture.py": "import torch\nsecret = 'sk-test'\n",
    "config/settings.yaml": "model: gpt-4o\nrate_limit: 10  # per minute\n",
}

TRICKY_PATTERNS = [
    r"foo\s+bar", r"^import", r"torch$", r"\.load\(", r"(?i)SECRET", r"secret", r"s", r"k", r"i",
    r"input", r"kelvin\s*=", r"^$", r"\s", r"", r"x{2,}", r"(a|b|)c", r"\bcuda\b|\bmps\b|\btpu\b",
    r"model.*capabilit|capabilit.*model|route.*model", r"import\s+torch", r"open(ai|telemetry)",
    r"""model\s*=\s*['"]gpt""", r"MODEL\s*=", r"(?<!un)pinned|foo", r"\d(?!\s*x)", r"foo(?!bar)",
    r"\Aimport", r"\bfoo\Z", r"a*+b|foo", r"(?>fo)o", r"[", r"(", r"last\s*=\s*foo$", r"\bx\b",
    r"robots\s+before", r"(?:model|client)\s*=\s*\w+", r"rate.?limit|throttle", r"(print|load)\(",
    r"export\s+(async\s+)?function\s+(GET|POST)\b", r"new\s+OpenAI\(", r"gpt-4o(-mini)?",
]


@pytest.fixture(scope="module")
def corpus() -> AnalyzerContext:
    files = dict(TRICKY_FILES)
    for rel in ("scanner/analyzers/_base.py", "scanner/analyzers/security_controls.py", "README.md"):
        # Paragraphs folded, so that every line is one the plain loop has to agree on.
        files[f"repo/{rel}"] = "\n".join(
            line[start:start + _base._LONG_LINE]
            for line in (REPO / rel).read_text(encoding="utf-8").split("\n")
            for start in range(0, max(1, len(line)), _base._LONG_LINE)
        )
    sample = build_analyzer_context(REPO / "tests" / "fixtures" / "sample_project")
    files.update({f"sample/{path}": content for path, content in sample.files.items()})
    return AnalyzerContext(files=files, file_list=sorted(files))


@pytest.fixture(scope="module")
def detector_patterns() -> list[tuple[str, int]]:
    """Every pattern the analyzers hand to the helpers when they scan a project."""
    run_all_analyzers(build_analyzer_context(REPO / "tests" / "fixtures" / "sample_project"))
    harvested = [(pattern, flags) for pattern, flags in _base._PLANS]
    assert len(harvested) > 150, "the analyzers should exercise a few hundred patterns"
    return sorted(set(harvested) | {(pattern, int(re.IGNORECASE)) for pattern in TRICKY_PATTERNS})


def test_fast_helpers_match_the_plain_loop_for_every_detector_pattern(
    corpus: AnalyzerContext, detector_patterns: list[tuple[str, int]]
) -> None:
    wrong: list[str] = []
    for pattern, flags in detector_patterns:
        checks = [
            ("search_files", search_files(corpus, pattern, flags), _plain_search_files(corpus, pattern, flags)),
            (
                "search_files(all)",
                search_files(corpus, pattern, flags, include_non_product=True),
                _plain_search_files(corpus, pattern, flags, include_non_product=True),
            ),
            (
                "search_files_with_lines",
                search_files_with_lines(corpus, pattern, flags),
                _plain_search_files_with_lines(corpus, pattern, flags),
            ),
            (
                "search_code_files",
                search_code_files(corpus, pattern, flags),
                _plain_search_code_files(corpus, pattern, flags),
            ),
            (
                "search_code_files(all)",
                search_code_files(corpus, pattern, flags, include_non_product=True),
                _plain_search_code_files(corpus, pattern, flags, include_non_product=True),
            ),
        ]
        wrong += [f"{name} {pattern!r}" for name, fast, plain in checks if fast != plain]
    assert not wrong, f"{len(wrong)} results differ from the plain loop, e.g. {wrong[:5]}"


def test_required_literals_never_rule_out_a_matching_line(
    corpus: AnalyzerContext, detector_patterns: list[tuple[str, int]]
) -> None:
    """The literal requirement is used on its own by the Art. 50 and lethal-trifecta checks."""
    lines = [
        line
        for path, content in corpus.files.items()
        if not path.startswith("repo/")
        for line in content.split("\n")
    ]
    folded = [fold_text(line) for line in lines]
    for pattern, flags in detector_patterns:
        try:
            compiled = re.compile(pattern, flags)
        except re.error:
            continue
        literals = required_literals(pattern, flags)
        if not literals:
            continue
        for line, low in zip(lines, folded, strict=True):
            if compiled.search(line):
                assert may_contain_match(literals, low), (pattern, line, literals)


# ─── What the literal requirement says ──────────────────────────────────────


@pytest.mark.parametrize(
    ("pattern", "expected"),
    [
        (r"\btorch\b", (("torch",),)),
        (r"torch\.load\s*\(", (("torch.load",),)),
        (r"import\s+torch", (("import", "torch"),)),
        (r"model.*fit|route.*human", (("human", "route"), ("model", "fit"))),
        (r"(?:api[_-]?key|secret)\s*=", (("api", "key"), ("secret",))),
        (r"foo\bbar", (("foobar",),)),  # zero-width assertions do not break a literal
        (r"TORCH", (("torch",),)),  # always compared lower-cased
    ],
)
def test_required_literals_reads_what_a_match_must_contain(pattern: str, expected: tuple) -> None:
    assert required_literals(pattern, re.IGNORECASE) == expected


@pytest.mark.parametrize(
    "pattern",
    [
        r"[a-z]+",  # no literal at all
        r"(foo)?",  # optional
        r"foo|\w+",  # one alternative promises nothing
        r"a|b",  # literals too short to be worth a search
        r"café",  # not ASCII: case rules differ, so nothing is assumed
        r"(",  # does not compile
    ],
)
def test_patterns_that_promise_nothing_skip_nothing(pattern: str) -> None:
    assert required_literals(pattern, re.IGNORECASE) == ()
    assert may_contain_match((), "anything at all")


def test_case_folding_follows_the_regex_engine_for_odd_letters() -> None:
    """`re.IGNORECASE` lets `s` match long s, `k` match the Kelvin sign and `i` match dotless i."""
    for pattern, line in [("secret", "ſecret"), ("kelvin", "Kelvin"), ("input", "ınput"), ("input", "İNPUT")]:
        assert re.search(pattern, line, re.IGNORECASE), (pattern, line)
        assert may_contain_match(required_literals(pattern, re.IGNORECASE), fold_text(line))


def test_folding_agrees_with_the_regex_engine_for_every_character() -> None:
    """Whatever character the engine accepts for an ASCII character, folding must turn into exactly it.

    "Exactly" matters: `İ` used to fold to `i` plus a combining dot, so `İNPUT`
    no longer contained `input` and a matching line was skipped.
    """
    every_character = "".join(chr(code) for code in range(sys.maxunicode + 1) if not 0xD800 <= code <= 0xDFFF)
    for wanted in "abcdefghijklmnopqrstuvwxyz0123456789_-.@(":
        accepted = set(re.findall(re.escape(wanted), every_character, re.IGNORECASE))
        assert wanted in accepted
        lost = sorted(ch for ch in accepted if fold_text(ch) != wanted)
        assert not lost, (wanted, [f"U+{ord(ch):04X}" for ch in lost])


def test_a_lookahead_past_the_line_end_keeps_the_plain_loop() -> None:
    r"""`\d(?!\s*x)` matches the line `1` even though the next line starts with ` x`."""
    ctx = AnalyzerContext(files={"a.txt": "1\n x\n"}, file_list=["a.txt"])
    assert search_files(ctx, r"\d(?!\s*x)") == [("a.txt", "1")]
    plan = _base._search_plan(r"\d(?!\s*x)", re.IGNORECASE)
    assert plan is not None and plan.prefilter is None and not plan.literals


def test_candidate_lines_need_every_literal_of_one_alternative_on_the_same_line() -> None:
    text = "\U0001f916 model here\nfit only\nthe model will fit\r\nroute to a human\nmodel\nfit"
    corpus = _Corpus([("a.py", "unrelated\nmodel fit"), ("b.py", text), ("c.py", "")])
    literals = ((b"model", b"fit"), (b"route", b"human"))
    assert corpus.candidates(literals) == frozenset({"a.py", "b.py"})
    assert corpus.candidate_lines("a.py", literals) == [1]
    assert corpus.candidate_lines("b.py", literals) == [2, 3]
    assert corpus.candidate_lines("c.py", literals) == []
    assert corpus.candidates(()) is None, "no requirement means every file stays a candidate"


def test_ts_token_line_numbers_are_unchanged() -> None:
    source = "import x from 'y';\n/* block comment */\nconst label = 'AI generated';\n\nfetchAnswer(prompt)\n<Badge>Made with AI</Badge>\n"
    calls, copy = _ts_tokens(source)
    assert (1, "y") in calls and (3, "label") in calls and (5, "fetchAnswer") in calls
    assert (3, "AI generated") in copy and (6, "Made with AI") in copy
    source_lines = source.split("\n")
    assert all(token in source_lines[line - 1] for line, token in calls + copy)


# ─── The same project must give the same report every time ──────────────────

SERVICE = '''from fastapi import FastAPI
from langchain.agents import AgentExecutor
from pydantic import BaseModel
import torch.nn as nn

app = FastAPI()


class Request(BaseModel):
    text: str


@app.post("/predict")
def predict(request: Request):
    layer_{n} = nn.Dropout(0.{n})
    try:
        result = check_result_{n}(request)
    except Exception:
        pass
    return result
'''

SCAN_SNIPPET = (
    "import json, sys\n"
    "from scanner import scan_project\n"
    "result = scan_project(sys.argv[1])\n"
    "print(json.dumps([c.model_dump(mode='json') for c in result.components], sort_keys=True))\n"
)


def test_evidence_does_not_depend_on_the_hash_seed(tmp_path: Path) -> None:
    """Evidence was picked from an unordered set: two runs named different files."""
    for n in range(1, 9):
        (tmp_path / f"service_{n}.py").write_text(SERVICE.replace("{n}", str(n)), encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("fastapi\nlangchain\npydantic\ntorch\n", encoding="utf-8")

    outputs = []
    for seed in ("1", "2", "3"):
        env = {**os.environ, "PYTHONHASHSEED": seed, "PYTHONPATH": str(REPO)}
        run = subprocess.run(
            [sys.executable, "-c", SCAN_SNIPPET, str(tmp_path)],
            capture_output=True, text=True, env=env, cwd=REPO, check=True, encoding="utf-8",
        )
        outputs.append(json.loads(run.stdout.strip().splitlines()[-1]))
    assert outputs[0] == outputs[1] == outputs[2]
    names = {component["name"] for component in outputs[0]}
    assert "Input validation on model endpoints" in names, "the test project must reach the code under test"


# ─── Long lines ─────────────────────────────────────────────────────────────

LONG = _base._LONG_LINE


def _in_long_line(pattern: str, line: str) -> bool:
    ctx = AnalyzerContext(files={"app/bundle.js": line}, file_list=["app/bundle.js"])
    return bool(search_files(ctx, pattern))


@pytest.mark.parametrize("before", [0, 1, LONG // 2 - 5, LONG // 2, LONG - 8, LONG - 1, LONG, LONG + 1, 5 * LONG + 7])
@pytest.mark.parametrize("pattern", [r"torch\.load\s*\(", r"\btorch\b.*\bmodel\b", r"load(?!ing)", r"model'\)$|model'\)\s", r"tor.h"])
def test_a_match_is_found_wherever_it_stands_in_a_long_line(before: int, pattern: str) -> None:
    for after in (0, 3 * LONG):
        line = "x " * (before // 2) + "x" * (before % 2) + " torch.load('model')" + " y" * (after // 2)
        assert _in_long_line(pattern, line), (before, after)


@pytest.mark.parametrize(
    ("pattern", "line"),
    [
        # A window's edge is not the edge of a word, of the line, or of what follows.
        (r"\bopenai\b", "a" * (LONG - 6) + "openaix" + "a" * LONG),
        (r"openai$", "a" * (LONG - 6) + "openai" + "a" * LONG),
        (r"openai(?!x)", "a" * (LONG - 6) + "openaix" + "a" * LONG),
        (r"^openai", "a" * (LONG // 2) + "openai" + "a" * LONG),
        (r"(?<!a)openai", "a" * (LONG // 2) + "openai" + "a" * LONG),
    ],
)
def test_the_edge_of_a_window_is_never_mistaken_for_an_edge_of_the_text(pattern: str, line: str) -> None:
    assert not re.search(pattern, line), "the sample must not match in the plain loop"
    assert not _in_long_line(pattern, line)


def test_an_ordinary_line_is_never_cut_because_another_one_is_long() -> None:
    line = "log.info('" + "y" * 340 + "'); db.delete(row)"
    for before in range(140, 620, 20):
        text = f"start\n{'y' * before} = 1\n    {line}\nLOGO = '{'z' * 700}'\nend"
        found = _base.bounded_search(re.compile(r"^(?!\s*@)[^\n]*\.delete\(", re.MULTILINE), text)
        assert found and "log.info" in found.group(0), before


def test_what_a_look_ahead_excludes_may_stand_behind_the_edge() -> None:
    pattern = re.compile(r"\bfetch\(\s*(?!request)")
    for size in range(LONG - 30, LONG + 5):
        text = 'x = "' + "a" * size + '"; fetch(request); y = "' + "b" * LONG + '"'
        assert _base.bounded_search(pattern, text) is None, size


def test_a_safeguard_far_along_a_long_line_still_counts() -> None:
    """For a safeguard a miss is not caution: it turns into a finding."""
    from scanner.analyzers.lethal_trifecta import _OVERSIGHT_GATE_PATTERNS, _has_match

    line = "The confidence " + "word " * 140 + "must pass the threshold"
    assert _has_match(line, _OVERSIGHT_GATE_PATTERNS, far=True)[0]
    assert not _has_match(line, _OVERSIGHT_GATE_PATTERNS)[0]
    assert not _has_match("threshold " + "word " * 140 + "confidence", [r"confidence.*?threshold"], far=True)[0]


def test_words_a_paragraph_apart_are_not_one_match() -> None:
    """`accurate ... limited`, 700 characters apart in a README, was evidence of rate limiting."""
    assert not _in_long_line(r"rate.*limit", "accurate " + "word " * 140 + "limited")
    assert _in_long_line(r"rate.*limit", "word " * 200 + "rate of the limit" + " word" * 200)


# What each pattern takes longest on: its own beginning, over and over, on one line.
CRAFTED = [
    (r"vault|aws.*secrets.*manager|SecretStr", "awsasecrets "),
    (r"mlflow.*log.*dataset|data.*provenance|data.*lineage", "mlflow log "),
    (r"audit.*trail|decision.*log|log.*(approv|reject|verdict)", "log"),
    (r"messages\.create\([^)]*\btools\s*=", "messages.create("),
    (r"log.*(predict|inference|response)|inference.*log|request.*log.*response", "request log "),
]


@pytest.mark.parametrize(
    ("pattern", "rewritten"),
    [
        (r"vault|aws.*secrets.*manager", r"vault|aws(?>.*?secrets).*manager"),
        (r"a.*?b.*?c.*?d", r"a(?>.*?b)(?>.*?c).*?d"),
        # Left alone: one wildcard, a wildcard inside a group, or a middle that can stretch.
        (r"route.*human|human.*fallback", None),
        (r"environ\[(.*?(KEY|TOKEN)).*?\]", None),
        (r"a.*\w+.*b", None),
        (r"x[.*].*y", None),
        (r"a\.*b.*c", None),
        (r"[]|.*].*a.*[^]|]+.*b", None),
        # The kept middle would hold text that the end needs.
        (r"a.*(?:foobar|foo).*bar", None),
        (r"x.*logs?.*s", None),
        (r"A.*foo\s*.*\sbar", None),
    ],
)
def test_only_the_patterns_that_go_back_for_nothing_are_rewritten(pattern: str, rewritten: str | None) -> None:
    assert _base.one_pass(pattern) == (rewritten or pattern)


@pytest.mark.parametrize(("pattern", "unit"), CRAFTED)
def test_a_crafted_line_takes_time_in_step_with_its_length(pattern: str, unit: str) -> None:
    line = unit * (400_000 // len(unit))
    ctx = AnalyzerContext(files={"src/a.py": line, "docs/a.md": line}, file_list=["src/a.py", "docs/a.md"])
    start = time.perf_counter()
    search_files(ctx, pattern)
    search_files_with_lines(ctx, pattern)
    search_code_files(ctx, pattern)
    _base.bounded_search(re.compile(pattern), line)
    # The plain loop needs hours for the first of these.
    assert time.perf_counter() - start < 20
