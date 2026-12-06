"""A scan must not be fooled by its own output, by prose, or by its own failures.

Each test pins one defect found in the December 2026 review: the scanner read
its saved baseline back as evidence, sorted paperwork into "fix before
shipping" on a substring, said "the Act does not apply" when a detector had
crashed, and sealed dossiers that covered a quarter of the files.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

import scanner.analyzers as analyzers
from scanner import cli, scan_project
from scanner.agent_views import concise_scan
from scanner.analyzers._base import Finding
from scanner.baseline import save_baseline
from scanner.dossier import generate_dossier
from scanner.founder_triage import (
    _classify_component_bucket,
    _detect_high_risk_verticals,
    build_founder_triage,
)
from scanner.mcp_server import tool_remediation_loop
from scanner.models import DiscoveredComponent, ScanResult
from scanner.paths import (
    is_engine_output,
    is_tool_managed_dir,
    is_unfinished_scaffold,
    walk_project_files,
)
from scanner.sarif import write_sarif
from scanner.settings import save_settings
from scanner.suppressions import load_rules

CHATBOT = '''"""Support chatbot."""
from fastapi import FastAPI
from openai import OpenAI

app = FastAPI()
client = OpenAI()


@app.post("/chat")
def chat(message: str) -> dict:
    reply = client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[{"role": "user", "content": message}],
    )
    return {"reply": reply.choices[0].message.content}
'''
API_KEY_LINE = 'OPENAI_KEY = "sk-' + "a1B2c3D4e5F6g7H8i9J0" + '"\n'


def _project(root: Path, extra: dict[str, str] | None = None) -> Path:
    (root / "app.py").write_text(CHATBOT, encoding="utf-8")
    (root / "requirements.txt").write_text("fastapi\nopenai\n", encoding="utf-8")
    for name, content in (extra or {}).items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return root


def _summary(result: ScanResult) -> tuple:
    return (
        result.overall_compliance_pct,
        result.total_files,
        sorted((c.name, c.file_path, c.compliance_impact) for c in result.components),
    )


# ─── The engine's own reports are not evidence ──────────────────────────────


def test_saved_reports_do_not_change_the_next_scan(tmp_path: Path) -> None:
    """Saving a baseline used to lift a two-file project from 8.7% to 24.3%."""
    root = _project(tmp_path)
    first = scan_project(root)

    save_baseline(first, root / ".eu-ai-act-baseline.json")
    save_baseline(first, root / "reports" / "my-own-name.json")
    write_sarif(first, root / "eu-ai-act.sarif.json")
    write_sarif(first, root / "ci" / "results.json")
    generate_dossier(first, root).export_json(root / "compliance-dossier.json")
    generate_dossier(first, root).export_json(root / "audit" / "release-7.json")

    assert _summary(scan_project(root)) == _summary(first)


def test_engine_output_is_recognised_by_name_and_by_shape() -> None:
    assert is_engine_output("compliance-dossier.json")
    assert is_engine_output("semgrep.sarif") and is_engine_output("codeql.SARIF.json")
    assert is_engine_output("x.json", '{"version": "2.1.0", "runs": [{"tool": {}}]}')
    assert is_engine_output("x.json", '{"dossier_id": "d", "dossier_integrity_hash": "h"}')
    assert not is_engine_output("package.json", '{"name": "app", "version": "2.1.0"}')
    assert not is_engine_output("app.py", '"runs" "version": "2.1.0"'), "only report files are sniffed"


def test_unfinished_scaffold_detection_ignores_mentions() -> None:
    assert is_unfinished_scaffold("x.py", "# antifragile-harness:scaffold - starter\nX = 1\n")
    assert is_unfinished_scaffold("CARD.md", "# Card\n\n## Use\n<FILL IN: the purpose>\n")
    # Talking about the convention is not being a scaffold.
    assert not is_unfinished_scaffold("README.md", "Templates use `<FILL IN: ...>` placeholders.\n")
    assert not is_unfinished_scaffold("gen.py", 'LINE = "# antifragile-harness:scaffold - x"\n')
    assert not is_unfinished_scaffold("x.py", "X = 1\n" * 400 + "# antifragile-harness:scaffold\n")
    assert not is_unfinished_scaffold("x.py", "<FILL IN: only documents count>\n")


def test_a_filled_in_template_counts_and_an_empty_one_does_not(tmp_path: Path) -> None:
    card = "# Model Card\n\n## Intended use\n<FILL IN: the intended purpose>\n\n## Limitations\nNone known.\n"
    root = _project(tmp_path, {"MODEL_CARD.md": card})
    empty = scan_project(root)
    assert empty.pending_scaffolds == ["MODEL_CARD.md"]
    assert "Model card detected" not in {c.name for c in empty.components}
    assert concise_scan(empty)["pending_scaffolds"] == ["MODEL_CARD.md"]
    assert "Starter files not finished" in cli._format_markdown(empty)

    (root / "MODEL_CARD.md").write_text(card.replace("<FILL IN: the intended purpose>", "Support chat."), encoding="utf-8")
    filled = scan_project(root)
    assert filled.pending_scaffolds == []
    assert "Model card detected" in {c.name for c in filled.components}


def test_symlinked_files_outside_the_root_are_not_read(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.py").write_text(API_KEY_LINE, encoding="utf-8")
    root = tmp_path / "project"
    root.mkdir()
    _project(root)
    (root / "real.py").write_text("X = 1\n", encoding="utf-8")
    try:
        os.symlink(outside / "secret.py", root / "linked.py")
        os.symlink(root / "real.py", root / "inside_link.py")
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available on this machine")

    names = {p.name for p in walk_project_files(root)}
    assert "linked.py" not in names
    assert "inside_link.py" in names, "a link that stays inside the project is fine"
    assert not any("secret" in c.name.lower() for c in scan_project(root).components)


# ─── Caches and toolchains inside the checkout are not the project ──────────

CACHE_TAG = "Signature: 8a477f597d28d172789f06886806bc55\n# This file is a cache directory tag.\n"


def _walked(root: Path) -> set[str]:
    return {p.relative_to(root).as_posix() for p in walk_project_files(root)}


@pytest.mark.parametrize(
    ("folder", "marker", "marker_content"),
    [
        ("pkg-cache", "CACHEDIR.TAG", CACHE_TAG),
        ("env-3.14", "pyvenv.cfg", "home = C:\\Python314\n"),
        ("toolchain", ".gitignore", "*\n"),
        ("uploads", ".gitignore", "# runtime data\n*\n!.gitignore\n"),
    ],
)
def test_tool_managed_folders_are_skipped_whatever_they_are_called(
    tmp_path: Path, folder: str, marker: str, marker_content: str
) -> None:
    """legit-ai kept 51,800 text files of uv cache and Python in its checkout."""
    root = _project(tmp_path, {
        f"{folder}/{marker}": marker_content,
        f"{folder}/leak.py": API_KEY_LINE,
        f"{folder}/deep/er/agent.py": CHATBOT,
    })
    clean = scan_project(root)

    assert not any(path.startswith(folder) for path in _walked(root))
    assert clean.total_files == 2
    assert not any((c.file_path or "").startswith(folder) for c in clean.components)


def test_ordinary_folders_with_similar_files_are_still_scanned(tmp_path: Path) -> None:
    root = _project(tmp_path, {
        "src/.gitignore": "*.log\n__pycache__/\n",
        "src/main.py": "X = 1\n",
        "notes/CACHEDIR.TAG": "not the standard signature\n",
        "notes/todo.md": "# Todo\n",
        "pkg/.gitignore": "*\n!keep_me.py\n",
        "pkg/keep_me.py": "Y = 2\n",
    })
    assert {"src/main.py", "notes/todo.md", "pkg/keep_me.py"} <= _walked(root)
    assert not is_tool_managed_dir(root / "src", [".gitignore", "main.py"])


def test_the_folder_you_ask_for_is_scanned_even_if_it_is_tool_managed(tmp_path: Path) -> None:
    root = _project(tmp_path, {".gitignore": "*\n", "pyvenv.cfg": "home = x\n"})
    assert "app.py" in _walked(root)
    assert scan_project(root).is_ai_system


@pytest.mark.parametrize("folder", [".uv-cache", ".uv-python", ".cache", ".pnpm-store", ".gradle", ".terraform"])
def test_known_cache_folders_are_skipped_by_name(tmp_path: Path, folder: str) -> None:
    root = _project(tmp_path, {f"{folder}/archive/leak.py": API_KEY_LINE})
    assert not any(path.startswith(folder) for path in _walked(root))


# ─── Founder triage ─────────────────────────────────────────────────────────


def _doc_gap(evidence: str, name: str = "No model card") -> DiscoveredComponent:
    return DiscoveredComponent(
        name=name, component_type="documentation", file_path="x.py", confidence=0.6,
        compliance_dimensions=["tech_docs"], compliance_impact="gap", details={"evidence": evidence},
    )


@pytest.mark.parametrize(
    "evidence",
    ["data source: internal", "docs = retrieval(query)", "def enforce_policy(x):", "resource limits", "executive summary"],
)
def test_ordinary_words_do_not_make_paperwork_a_ship_blocker(evidence: str) -> None:
    assert _classify_component_bucket(_doc_gap(evidence)) == "later_2027"


@pytest.mark.parametrize(
    "evidence",
    ["result = eval(user_input)", "possible RCE via template", "os.system(cmd, shell=True)", "api_key = load()", "see .mcp.json"],
)
def test_real_exploit_keywords_still_do(evidence: str) -> None:
    assert _classify_component_bucket(_doc_gap(evidence)) == "ship_now"


def test_file_names_do_not_invent_a_high_risk_vertical() -> None:
    def detect(path: str) -> list[str]:
        comp = DiscoveredComponent(name="x", component_type="logging_monitoring", file_path=path,
                                   confidence=0.5, compliance_impact="gap")
        return _detect_high_risk_verticals(ScanResult(project_name="demo", components=[comp]))

    assert detect("src/diagnostics/resume_training.py") == []
    assert detect("scanner/founder_triage.py") == []
    assert detect("hr/resume_screening.py") == ["Employment / HR (Annex III(4))"]
    assert detect("app/CreditScoring/model.py") == ["Creditworthiness / Finance (Annex III(5)(b))"]
    assert detect("clinic/patient_triage.py") == ["Healthcare / Emergency (Annex III(5)(d))"]


# ─── A crashed check is reported, not hidden ────────────────────────────────


def _boom(_ctx):
    raise RuntimeError("boom")


def test_a_crashed_scope_detector_never_yields_does_not_apply(tmp_path: Path, monkeypatch) -> None:
    for analyzer_id in ("ai_frameworks", "model_typology", "agent_inventory"):
        monkeypatch.setitem(analyzers.ANALYZER_REGISTRY, analyzer_id, _boom)
    result = scan_project(_project(tmp_path))

    assert result.analyzer_errors == ["agent_inventory", "ai_frameworks", "model_typology"]
    assert result.is_ai_system is False and result.compliance_scores == {}
    assert "could not be determined" in result.scope_note
    assert "No AI system detected" not in result.scope_note

    triage = build_founder_triage(result)
    assert triage.headline.startswith("Scan incomplete")
    assert "do not appear to apply" not in triage.brief_markdown
    assert "No conclusion can be drawn" in triage.brief_markdown

    view = concise_scan(result)
    assert view["analyzer_errors"] == result.analyzer_errors
    assert "do not conclude" in view["more"]
    assert "Scope could not be determined" in cli._format_markdown(result)


def test_a_crashed_ordinary_check_marks_the_scan_incomplete(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setitem(analyzers.ANALYZER_REGISTRY, "documentation", _boom)
    result = scan_project(_project(tmp_path))

    assert result.is_ai_system is True
    assert result.analyzer_errors == ["documentation"]
    assert "Scan incomplete: the check(s) documentation failed" in build_founder_triage(result).brief_markdown
    assert concise_scan(result)["analyzer_errors"] == ["documentation"]


def test_a_healthy_scan_reports_no_errors(tmp_path: Path) -> None:
    result = scan_project(_project(tmp_path))
    assert result.analyzer_errors == [] and result.pending_scaffolds == []
    assert "analyzer_errors" not in concise_scan(result)


# ─── Dossier ────────────────────────────────────────────────────────────────


def test_dossier_manifest_covers_every_scanned_file(tmp_path: Path) -> None:
    root = _project(tmp_path, {
        "src/util.py": 'def add(a, b):\n    """Add."""\n    return a + b\n',
        "src/prompt.py": "SYSTEM = 'be nice'\n",
        "node_modules/x/index.js": "x\n",
    })
    result = scan_project(root)
    dossier = generate_dossier(result, root)

    listed = {f.relative_path for f in dossier.file_manifest}
    assert listed == {"app.py", "requirements.txt", "src/util.py", "src/prompt.py"}
    assert len(listed) == result.total_files

    # Sealing a second dossier next to the first must not list the first.
    dossier.export_json(root / "compliance-dossier.json")
    again = {f.relative_path for f in generate_dossier(scan_project(root), root).file_manifest}
    assert again == listed


def test_dossier_manifest_never_lists_files_outside_the_project(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("top secret", encoding="utf-8")
    root = tmp_path / "project"
    root.mkdir()
    _project(root)
    external = [
        Finding(id=f"x{i}", category="external_security_sarif", title=f"[t] r{i}: m", description="d",
                file_path=path, confidence=0.9, compliance_impact="gap", compliance_dimensions=["security"])
        for i, path in enumerate([str(outside / "secret.txt").replace("\\", "/"), "../outside/secret.txt"])
    ]
    result = scan_project(root, external_findings=external, external_sources=["t"])
    manifest = [f.relative_path for f in generate_dossier(result, root).file_manifest]
    assert not any("secret" in path for path in manifest)
    assert "app.py" in manifest


# ─── Analyzer precision ─────────────────────────────────────────────────────


def test_secrets_are_found_in_files_whose_name_merely_contains_test(tmp_path: Path) -> None:
    root = _project(tmp_path, {
        "src/latest_config.py": API_KEY_LINE,
        "contest/settings.py": API_KEY_LINE,
        "attestation.py": API_KEY_LINE,
        "tests/test_keys.py": API_KEY_LINE,
        "config.example.py": API_KEY_LINE,
    })
    flagged = {
        ff.file_path for ff in scan_project(root).file_findings
        if any("hardcoded secret" in gap.lower() for gap in ff.gaps)
    }
    assert flagged == {"src/latest_config.py", "contest/settings.py", "attestation.py"}


def test_readme_words_are_not_security_controls(tmp_path: Path) -> None:
    readme = "# App\n\nDocs: https://example.com. You need permission to use it. Rate limits apply; we use OAuth.\n"
    result = scan_project(_project(tmp_path, {"README.md": readme}))
    positives = {c.name for c in result.components if c.component_type == "security_controls" and c.compliance_impact == "positive"}
    assert positives == set()
    assert result.compliance_scores.get("access_control") != 100.0


def test_code_and_dependency_manifests_still_count(tmp_path: Path) -> None:
    root = _project(tmp_path, {
        "requirements.txt": "fastapi\nopenai\nslowapi\n",
        "auth.py": "def has_permission(user, action):\n    return action in user.roles\n",
    })
    positives = {c.name for c in scan_project(root).components if c.compliance_impact == "positive"}
    assert "Rate limiting configured" in positives
    assert "Role-based access control detected" in positives


# ─── CLI and settings ───────────────────────────────────────────────────────


def test_cli_fix_shows_no_percentage_for_a_non_ai_project(tmp_path: Path, capsys) -> None:
    (tmp_path / "hello.py").write_text("print('hi')\n", encoding="utf-8")
    assert cli.main([str(tmp_path), "--fix"]) == 0
    out = capsys.readouterr().out
    assert "out of EU AI Act scope" in out and "%" not in out


def test_cli_fix_on_a_file_is_a_clean_error(tmp_path: Path, capsys) -> None:
    target = tmp_path / "hello.py"
    target.write_text("print('hi')\n", encoding="utf-8")
    assert cli.main([str(target), "--fix"]) == 2
    assert capsys.readouterr().err.startswith("error: Not a directory")


def test_saving_settings_moves_suppressions_out_of_a_pre_rename_config(tmp_path: Path) -> None:
    (tmp_path / ".eu-ai-act-scanner.toml").write_text(
        '[scanner]\nmode = "deterministic"\n\n[[suppress]]\ntitle = "x"\nreason = "because"\n', encoding="utf-8"
    )
    assert len(load_rules(tmp_path)[0]) == 1
    save_settings(mode="assisted", project_root=tmp_path)
    rules, problems = load_rules(tmp_path)
    assert [r.reason for r in rules] == ["because"] and problems == []


# ─── MCP fix tool ───────────────────────────────────────────────────────────


def test_mcp_fix_plan_is_founder_ordered_and_honest(tmp_path: Path) -> None:
    root = _project(tmp_path, {".env": "X=1\n"})
    plan = tool_remediation_loop(str(root), response_format="concise")

    assert plan["plan"] == "Free plan"
    assert plan["real_fixes_applied"] == 0 and plan["starter_files_written"] == 0
    kinds = [p["kind"] for p in plan["proposals"]]
    assert kinds[0] == "real fix" and plan["proposals"][0]["status"] == "needs Pro"
    first_starter = next(p for p in plan["proposals"] if p["kind"] == "starter file")
    assert first_starter["article"] == "Art. 50", "the live duty leads, not 2027 paperwork"
    assert "regressions_avoided" not in plan
    assert "upgrade_hint" in plan

    assert "unknown profile" in tool_remediation_loop(str(root), profile="nope")["error"]
    regulatory = tool_remediation_loop(str(root), profile="regulatory", response_format="concise")
    assert next(p for p in regulatory["proposals"] if p["kind"] == "starter file")["article"] != "Art. 50"


def test_mcp_fix_apply_reports_starter_files_to_complete(tmp_path: Path) -> None:
    root = _project(tmp_path)
    done = tool_remediation_loop(str(root), apply=True, response_format="concise")
    assert done["starter_files_written"] == 3
    assert done["baseline_overall"] == done["final_overall"]
    assert len(done["starter_files_to_complete"]) == 3
    assert "not evidence" in done["note"]
    assert json.dumps(done).count("http") == 0


# ─── A call written about is not a call made ────────────────────────────────

DOCUMENTED_CALL = '''"""Detect image generation.

A call such as ``requests.post(".../v1/images/generations")`` still counts,
and so does requests.get(url) written in prose.
"""

EXAMPLE = "requests.get(url)"


def marker() -> str:
    return EXAMPLE
'''

REAL_CALLS = '''import requests


def fetch(url, session):
    first = requests.get(url)
    second = requests.post(
        url,
        json={"a": 1},
    )
    safe = requests.get(url, timeout=5)
    also_safe = requests.put(
        url,
        timeout=10,
    )
    return first, second, safe, also_safe, session.requests.delete(url)
'''


def _timeout_gap_lines(files: dict[str, str]) -> list[tuple[str, int | None]]:
    from scanner.analyzers._base import AnalyzerContext
    from scanner.analyzers.security_controls import analyze_security_controls

    result = analyze_security_controls(AnalyzerContext(files=files, file_list=sorted(files)))
    return [
        (f.file_path, f.line_number)
        for f in result.findings
        if f.id.startswith("sec-http-timeout-missing-")
    ]


def test_an_http_call_in_a_docstring_or_string_is_not_a_missing_timeout() -> None:
    """legit-ai was told to add a timeout to a call that exists only in a docstring."""
    assert _timeout_gap_lines({"app/detector.py": DOCUMENTED_CALL}) == []


def test_real_http_calls_without_a_timeout_are_each_reported_on_their_line() -> None:
    assert _timeout_gap_lines({"app/client.py": REAL_CALLS}) == [
        ("app/client.py", 5), ("app/client.py", 6), ("app/client.py", 15),
    ]


def test_a_file_that_does_not_parse_falls_back_to_the_text_check() -> None:
    broken = "import requests\nrequests.get(url)\nrequests.get(url, timeout=3)\ndef broken(:\n"
    assert _timeout_gap_lines({"app/broken.py": broken}) == [("app/broken.py", 2)]
