"""The fix loop: an honest plan, starter files that are never evidence, and
real fixes that are kept only when a re-scan shows their gap closed.

Hermetic and offline. Every test runs on the free plan (tests/conftest.py)
unless it passes a license explicitly, and every apply-mode test works on a
copy under pytest's ``tmp_path``.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from scanner import scan_project
from scanner.fix_loop import (
    DETERMINISTIC_FIXERS,
    REAL_FIXERS,
    FixLoopResult,
    FixProposal,
    _add_request_timeouts,
    main,
    rank_gaps,
    run_fix_loop,
)
from scanner.founder_triage import build_founder_triage
from scanner.licensing import FREE_SCAFFOLDS_PER_RUN, License
from scanner.paths import SCAFFOLD_MARKER, is_unfinished_scaffold

FIXTURE = Path(__file__).parent / "fixtures" / "sample_project"
NON_AI_FIXTURE = Path(__file__).parent / "fixtures" / "non_ai_project"

FREE = License()
PRO = License(tier="pro", licensee="Test Co")
TEAM = License(tier="team", licensee="Test Co")

CHATBOT = '''"""Support chatbot."""
import requests
from fastapi import FastAPI
from openai import OpenAI

app = FastAPI()
client = OpenAI()


@app.post("/chat")
def chat(message: str) -> dict:
    requests.post("https://hooks.example/audit", json={"m": message})
    reply = client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[{"role": "user", "content": message}],
    )
    return {"reply": reply.choices[0].message.content}
'''
RISKY_SETTINGS = {
    "model": "keep-me",
    "permissions": {"allow": ["Bash(*)", "Read"], "defaultMode": "bypassPermissions"},
    "enableAllProjectMcpServers": True,
}
ART50_GAP = "Conversational AI surface with no Art. 50(1) AI-interaction disclosure"


@pytest.fixture
def project(tmp_path) -> Path:
    """A writable copy of the fixture project under tmp_path."""
    dst = tmp_path / "proj"
    shutil.copytree(FIXTURE, dst, ignore=shutil.ignore_patterns("__pycache__"))
    return dst


@pytest.fixture
def non_ai_project(tmp_path) -> Path:
    """A writable copy of the non-AI fixture under tmp_path."""
    dst = tmp_path / "nonai"
    shutil.copytree(NON_AI_FIXTURE, dst, ignore=shutil.ignore_patterns("__pycache__"))
    return dst


@pytest.fixture
def chatbot(tmp_path) -> Path:
    """A chatbot with no AI notice, risky Claude Code settings, an unignored .env and an untimed HTTP call."""
    root = tmp_path / "chatbot"
    root.mkdir()
    (root / "app.py").write_text(CHATBOT, encoding="utf-8")
    (root / "requirements.txt").write_text("fastapi\nopenai\nrequests\n", encoding="utf-8")
    (root / ".env").write_text("X=1\n", encoding="utf-8")
    (root / ".claude").mkdir()
    (root / ".claude" / "settings.json").write_text(json.dumps(RISKY_SETTINGS), encoding="utf-8")
    return root


def _project_files(root: Path) -> dict[str, bytes]:
    """Relative POSIX path -> bytes for every non-cache file under ``root``."""
    return {
        str(p.relative_to(root)).replace("\\", "/"): p.read_bytes()
        for p in root.rglob("*")
        if p.is_file() and "__pycache__" not in str(p)
    }


def _gaps(root: Path) -> set[str]:
    return {c.name for c in scan_project(root).components if c.compliance_impact == "gap"}


# ─── Starter files are honest ─────────────────────────────────────────────


def test_scaffolders_cover_required_keys():
    required = {
        "logging", "human_oversight", "tech_docs", "test_suite",
        "data_gov", "documentation", "fairness_testing", "configuration",
        "tool_governance", "claude_code_security",
    }
    assert required <= set(DETERMINISTIC_FIXERS)


def test_every_starter_file_is_marked_and_ignored_by_the_scanner(tmp_path):
    for key, fixer in DETERMINISTIC_FIXERS.items():
        proposal = fixer(tmp_path)
        assert isinstance(proposal, FixProposal)
        assert proposal.action == "scaffold" and proposal.tier == "free", key
        assert proposal.creates_file is True
        assert proposal.content.strip() and proposal.target_path and proposal.verification
        assert SCAFFOLD_MARKER in proposal.content.splitlines()[0], f"{key} does not start with the marker"
        assert is_unfinished_scaffold(proposal.target_path, proposal.content), key


def test_document_templates_only_hold_placeholders(tmp_path):
    """MODEL_CARD / DATA_CARD must not fabricate facts — only <FILL IN: ...>."""
    for key in ("tech_docs", "data_gov", "fria", "documentation"):
        proposal = DETERMINISTIC_FIXERS[key](tmp_path)
        assert "<FILL IN:" in proposal.content, f"{key} template lacks placeholders"


def test_starter_code_makes_no_false_claims(tmp_path):
    art50 = DETERMINISTIC_FIXERS["art50_transparency"](tmp_path).content
    assert "c2pa_watermark" not in art50, "a no-op watermark function must not ship as a control"
    assert "This file does not do that" in art50
    tests = DETERMINISTIC_FIXERS["test_suite"](tmp_path).content
    assert "pytest.mark.skip" in tests and "assert 0.0 <=" not in tests, "no tautological tests"
    policy = DETERMINISTIC_FIXERS["tool_governance"](tmp_path).content
    assert "antifragile-harness@1.0.0" not in policy, "no invented version pin"
    for name in ("ALLOWED_HOSTS", "@require_scope", "PINNED_MCP_SERVERS"):
        assert name in policy


def test_areas_without_a_matching_starter_file_get_none():
    from scanner.fix_loop import _fixer_key_for_dimension

    assert _fixer_key_for_dimension("tool_governance") == "tool_governance"
    assert _fixer_key_for_dimension("content_transparency") == "art50_transparency"
    # A Dockerfile is no answer to a security gap, nor a checklist to access control.
    assert _fixer_key_for_dimension("security") is None
    assert _fixer_key_for_dimension("access_control") is None


# ─── rank_gaps ────────────────────────────────────────────────────────────


def test_rank_gaps_only_returns_actionable_dimensions():
    result = scan_project(FIXTURE)
    ranked = rank_gaps(result)
    assert ranked, "fixture has known gaps — ranking must not be empty"
    for dim_id, score in ranked:
        assert score < 85.0
        assert dim_id in result.compliance_scores


def test_rank_gaps_startup_profile_prioritises_live_and_security_blockers():
    from scanner.models import ScanResult

    synthetic = ScanResult(
        project_name="StartupAI",
        is_ai_system=True,
        compliance_scores={
            "risk_mgmt": 20.0, "data_gov": 20.0, "tech_docs": 20.0, "fundamental_rights": 20.0,
            "content_transparency": 20.0, "tool_governance": 20.0, "security": 20.0,
            "access_control": 20.0, "logging": 20.0,
        },
    )
    startup_order = [dim for dim, _score in rank_gaps(synthetic, profile="startup")]
    reg_order = [dim for dim, _score in rank_gaps(synthetic, profile="regulatory")]

    assert reg_order[0] == "risk_mgmt"
    assert startup_order[:5] == ["content_transparency", "tool_governance", "security", "access_control", "logging"]
    assert startup_order.index("logging") < startup_order.index("data_gov")


def test_rank_gaps_and_fix_loop_reject_unknown_profile(project):
    result = scan_project(project)
    with pytest.raises(ValueError, match="Unknown fix-loop profile"):
        rank_gaps(result, profile="invalid")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="Unknown fix-loop profile"):
        run_fix_loop(project, profile="invalid")  # type: ignore[arg-type]


# ─── Out-of-scope (non-AI project) ────────────────────────────────────────


def test_non_ai_project_gets_no_plan_and_no_writes(non_ai_project):
    assert rank_gaps(scan_project(NON_AI_FIXTURE)) == []
    before = _project_files(non_ai_project)
    result = run_fix_loop(non_ai_project, apply=True, license_=PRO)

    assert _project_files(non_ai_project) == before, "out-of-scope apply must write nothing"
    assert result.proposals == [] and result.applied == [] and result.scaffolded == []
    assert result.is_ai_system is False and result.scope_note
    assert result.iterations == 0 and result.overall_delta == 0.0


def test_cli_non_ai_reports_out_of_scope(non_ai_project, capsys):
    assert main([str(non_ai_project)]) == 0
    out = capsys.readouterr().out.lower()
    assert "out of eu ai act scope" in out
    assert "%" not in out, "no percentage for a project the Act does not cover"


# ─── The plan (dry run) ───────────────────────────────────────────────────


def test_dry_run_is_the_default_and_writes_nothing(chatbot):
    before = _project_files(chatbot)
    result = run_fix_loop(chatbot, profile="startup")

    assert _project_files(chatbot) == before, "a dry run must not write any files"
    assert isinstance(result, FixLoopResult)
    assert result.applied == [] and result.scaffolded == [] and result.refused == {}
    assert result.final_overall == result.baseline_overall and result.overall_delta == 0.0
    assert result.llm_used is False


def test_plan_lists_real_fixes_and_starter_files_with_their_tier(chatbot):
    result = run_fix_loop(chatbot, profile="startup")
    by_id = {p.id: p for p in result.proposals}

    for real in ("fix-claude-settings", "fix-gitignore-env", "fix-http-timeouts-app-py"):
        assert by_id[real].action == "fix" and by_id[real].tier == "pro"
        assert by_id[real].change_summary, "a real fix says what it changes"
    assert by_id["fix-art50-transparency"].action == "scaffold"
    # Real fixes come first, then starter files in startup order (Art. 50 leads).
    kinds = [p.action for p in result.proposals]
    assert kinds == sorted(kinds, key=lambda k: k != "fix")
    assert next(p.id for p in result.proposals if p.action == "scaffold") == "fix-art50-transparency"
    # The free plan is told what an apply would leave out, in one sentence.
    assert result.locked == ["fix-claude-settings", "fix-gitignore-env", "fix-http-timeouts-app-py"]
    assert len(result.not_written) == len([p for p in result.proposals if p.action == "scaffold"]) - 3
    assert result.upgrade_hint.count("Activate one with") == 1
    assert "http" not in result.upgrade_hint.lower(), "no URLs in reports"


def test_plan_never_promises_a_file_that_already_exists(chatbot):
    (chatbot / "MODEL_CARD.md").write_text("# Our model card\n\nReal content.\n", encoding="utf-8")
    result = run_fix_loop(chatbot, license_=PRO)
    assert "MODEL_CARD.md" not in {p.target_path for p in result.proposals}
    assert "Dockerfile" not in {p.target_path for p in result.proposals if p.dimension == "security"}


# ─── Free plan: starter files, never evidence ─────────────────────────────


def test_free_apply_writes_three_starter_files_and_moves_no_score(chatbot):
    gaps_before = _gaps(chatbot)
    before = _project_files(chatbot)

    result = run_fix_loop(chatbot, apply=True, profile="startup")
    after = _project_files(chatbot)

    assert result.tier == "free"
    assert len(result.scaffolded) == FREE_SCAFFOLDS_PER_RUN
    assert len(set(after) - set(before)) == FREE_SCAFFOLDS_PER_RUN
    assert all(after[path] == data for path, data in before.items()), "no existing file may change"
    # The headline bug: an unused constants file used to take Art. 50 from 0% to 100%.
    assert result.final_overall == result.baseline_overall
    assert not any(result.dimension_deltas.values())
    assert _gaps(chatbot) == gaps_before
    assert ART50_GAP in gaps_before
    assert result.applied == [] and result.receipts == [] and result.receipts_path == ""
    assert sorted(result.pending_scaffolds) == sorted(set(after) - set(before))


def test_the_brief_still_shows_the_blocker_and_names_the_starter_files(chatbot):
    run_fix_loop(chatbot, apply=True, profile="startup")
    triage = build_founder_triage(scan_project(chatbot))
    assert ART50_GAP in [item.title for item in triage.ship_now]
    assert "starter file(s) from a fix run are not finished" in triage.brief_markdown


def test_free_plan_does_not_apply_real_fixes(chatbot):
    settings_before = (chatbot / ".claude" / "settings.json").read_bytes()
    result = run_fix_loop(chatbot, apply=True, profile="startup")
    assert result.locked and result.applied == []
    assert (chatbot / ".claude" / "settings.json").read_bytes() == settings_before
    assert not (chatbot / ".gitignore").exists()
    assert "Pro license unlocks applying real fixes" in result.upgrade_hint


def test_a_second_run_writes_the_next_files_and_never_rewrites(chatbot):
    first = run_fix_loop(chatbot, apply=True, profile="startup")
    snapshot = _project_files(chatbot)
    second = run_fix_loop(chatbot, apply=True, profile="startup")

    assert not set(first.scaffolded) & set(second.scaffolded)
    assert second.already_present, "files from the first run are reported, not re-proposed"
    after = _project_files(chatbot)
    assert all(after[path] == data for path, data in snapshot.items())


def test_completing_a_starter_file_is_what_closes_the_gap(chatbot):
    run_fix_loop(chatbot, apply=True, profile="startup")
    target = chatbot / "compliance_evidence" / "transparency_disclosure.py"
    assert ART50_GAP in _gaps(chatbot)

    # Wire it in: the endpoint returns the notice, and the marker line goes.
    app = (chatbot / "app.py").read_text(encoding="utf-8")
    app = app.replace(
        "from openai import OpenAI",
        "from openai import OpenAI\nfrom compliance_evidence.transparency_disclosure import AI_DISCLOSURE_NOTICE",
    ).replace('return {"reply"', 'return {"notice": AI_DISCLOSURE_NOTICE, "reply"')
    (chatbot / "app.py").write_text(app, encoding="utf-8")
    lines = target.read_text(encoding="utf-8").splitlines(keepends=True)
    target.write_text("".join(lines[1:]), encoding="utf-8")

    scan = scan_project(chatbot)
    assert ART50_GAP not in {c.name for c in scan.components if c.compliance_impact == "gap"}
    assert "compliance_evidence/transparency_disclosure.py" not in scan.pending_scaffolds


def test_top_n_cannot_exceed_the_free_limit(chatbot):
    result = run_fix_loop(chatbot, apply=True, top_n=8, profile="startup")
    assert len(result.scaffolded) == FREE_SCAFFOLDS_PER_RUN
    assert run_fix_loop(chatbot, apply=True, top_n=0).scaffolded == []


# ─── Pro: real fixes, verified ────────────────────────────────────────────


def test_pro_apply_closes_the_gaps_it_fixes(chatbot):
    gaps_before = _gaps(chatbot)
    result = run_fix_loop(chatbot, apply=True, profile="startup", license_=PRO)

    assert result.applied == ["fix-claude-settings", "fix-gitignore-env", "fix-http-timeouts-app-py"]
    assert result.locked == [] and result.not_written == [] and result.unverified == []
    assert result.final_overall > result.baseline_overall
    assert not {d: v for d, v in result.dimension_deltas.items() if v < 0}

    closed = gaps_before - _gaps(chatbot)
    assert closed == {
        ".env file not in .gitignore",
        "Overprivileged Claude Code permissions configuration",
        "Unrestricted MCP server auto-approval enabled in Claude Code settings",
        "HTTP request missing explicit timeout=",
    }
    # The reported score is what an independent scan of the tree gives.
    assert result.final_overall == pytest.approx(scan_project(chatbot).overall_compliance_pct, abs=0.05)
    # Starter files were all written, and still close nothing.
    assert len(result.scaffolded) > FREE_SCAFFOLDS_PER_RUN
    assert ART50_GAP in _gaps(chatbot)


def test_claude_settings_fix_removes_only_what_is_dangerous(chatbot):
    run_fix_loop(chatbot, apply=True, license_=PRO)
    settings = json.loads((chatbot / ".claude" / "settings.json").read_text(encoding="utf-8"))

    assert settings["model"] == "keep-me", "unrelated keys survive"
    assert settings["permissions"]["allow"] == ["Read"]
    assert "defaultMode" not in settings["permissions"]
    assert settings["enableAllProjectMcpServers"] is False
    assert "Read(./.env)" in settings["permissions"]["deny"]
    assert "Bash(sudo:*)" in settings["permissions"]["deny"]


def test_gitignore_fix_appends_and_keeps_existing_lines(chatbot):
    (chatbot / ".gitignore").write_text("node_modules/\n", encoding="utf-8")
    run_fix_loop(chatbot, apply=True, license_=PRO)
    lines = (chatbot / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert lines[0] == "node_modules/"
    assert ".env" in lines and "!.env.example" in lines


def test_add_request_timeouts_edits_every_call_shape():
    source = (
        "import requests\n"
        "r = requests.get(url)\n"
        "requests.post(\n    url,\n    json=p,\n)\n"
        "requests.put(u, timeout=3)\n"
        'x = requests.get("a)b", params={"q": (1, 2)})\n'
        "requests.delete()\n"
    )
    new, edited, unfixable = _add_request_timeouts(source)
    assert (edited, unfixable) == (4, 0)
    assert "requests.get(url, timeout=30)" in new
    assert "json=p, timeout=30,\n)" in new
    assert "requests.put(u, timeout=3)" in new, "a call that has a timeout is left alone"
    assert 'requests.get("a)b", params={"q": (1, 2)}, timeout=30)' in new
    assert "requests.delete(timeout=30)" in new
    compile(new, "<fixed>", "exec")


def test_add_request_timeouts_is_careful():
    # **kwargs may already carry a timeout: a person has to decide.
    assert _add_request_timeouts("requests.get(u, **kw)\n") == ("requests.get(u, **kw)\n", 0, 1)
    # Line endings of the edited file are kept.
    assert _add_request_timeouts("import requests\r\nrequests.get(u)\r\n")[0] == (
        "import requests\r\nrequests.get(u, timeout=30)\r\n"
    )
    # Mentions in strings and comments are not calls.
    untouched = 's = "requests.get(url)"  # requests.post(x)\n'
    assert _add_request_timeouts(untouched) == (untouched, 0, 0)
    # Broken source is returned as is.
    assert _add_request_timeouts("def (:\n")[1] == 0


def test_http_timeout_fix_skips_a_file_it_cannot_fix_completely(chatbot):
    app = (chatbot / "app.py").read_text(encoding="utf-8").replace(
        'requests.post("https://hooks.example/audit", json={"m": message})',
        'requests.post("https://hooks.example/audit", **{"json": {"m": message}})',
    )
    (chatbot / "app.py").write_text(app, encoding="utf-8")
    result = run_fix_loop(chatbot, apply=True, license_=PRO)
    assert not any(pid.startswith("fix-http-timeouts") for pid in result.applied)
    assert (chatbot / "app.py").read_text(encoding="utf-8") == app


def test_a_real_fix_that_does_not_close_its_gap_is_rolled_back(chatbot, monkeypatch):
    """Verification is by re-scan: a fix whose gap is still reported never stays."""
    original = (chatbot / ".claude" / "settings.json").read_bytes()

    def useless_fix(scan, root):
        return FixProposal(
            id="fix-claude-settings", dimension="access_control", article="Art. 15", title="t",
            rationale="r", fix_kind="deterministic", target_path=".claude/settings.json",
            content=json.dumps({**RISKY_SETTINGS, "note": "changed nothing that matters"}),
            creates_file=False, verification="v", action="fix", tier="pro",
            closes=["Overprivileged Claude Code permissions configuration"],
            closes_path=".claude/settings.json",
        )

    monkeypatch.setitem(REAL_FIXERS, "claude_settings", useless_fix)
    result = run_fix_loop(chatbot, apply=True, license_=PRO)

    assert "fix-claude-settings" in result.unverified
    assert "fix-claude-settings" not in result.applied
    assert (chatbot / ".claude" / "settings.json").read_bytes() == original, "restored byte for byte"


def test_a_real_fix_that_lowers_a_score_is_rolled_back(chatbot, monkeypatch):
    import scanner.fix_loop as fix_loop

    before = _project_files(chatbot)
    monkeypatch.setattr(fix_loop, "_regressed_dimensions", lambda _before, _after: ["security"])
    result = run_fix_loop(chatbot, apply=True, top_n=0, license_=PRO)

    assert result.applied == []
    assert set(result.skipped_regressions) == {"fix-claude-settings", "fix-gitignore-env", "fix-http-timeouts-app-py"}
    assert _project_files(chatbot) == before, "every edit undone, the new .gitignore removed"


def test_a_failing_fixer_never_breaks_the_plan(chatbot, monkeypatch):
    def boom(scan, root):
        raise RuntimeError("boom")

    monkeypatch.setitem(REAL_FIXERS, "claude_settings", boom)
    result = run_fix_loop(chatbot, license_=PRO)
    assert "fix-gitignore-env" in {p.id for p in result.proposals}


# ─── Team: receipts ───────────────────────────────────────────────────────


def test_team_apply_writes_receipts_that_the_dossier_seals(chatbot):
    from scanner.dossier import generate_dossier
    from scanner.receipts import load_receipts

    result = run_fix_loop(chatbot, apply=True, license_=TEAM)

    assert result.receipts_path == ".antifragile-harness/fix-receipts.jsonl"
    receipts = load_receipts(chatbot)
    assert len(receipts) == len(result.applied) + len(result.scaffolded) == len(result.receipts)
    settings_receipt = next(r for r in receipts if r.fix_id == "fix-claude-settings")
    assert settings_receipt.action == "fix"
    assert settings_receipt.sha256_before and settings_receipt.sha256_after
    assert settings_receipt.sha256_before != settings_receipt.sha256_after
    assert settings_receipt.gaps_closed

    scan = scan_project(chatbot)
    assert not any(".antifragile-harness" in ff.file_path for ff in scan.file_findings), "never scanned"
    dossier = generate_dossier(scan, chatbot)
    assert len(dossier.fix_receipts) == len(receipts)
    assert any("Tighten .claude/settings.json" in line for line in dossier.applied_remediations)
    assert not any(".antifragile-harness" in f.relative_path for f in dossier.file_manifest)


def test_pro_apply_keeps_no_receipts_and_says_so_once(chatbot):
    result = run_fix_loop(chatbot, apply=True, license_=PRO)
    assert result.receipts == [] and result.receipts_path == ""
    assert not (chatbot / ".antifragile-harness").exists()
    assert "Team license unlocks fix receipts" in result.upgrade_hint


# ─── Safety ───────────────────────────────────────────────────────────────


def test_run_fix_loop_rejects_non_directory(tmp_path):
    f = tmp_path / "not_a_dir.txt"
    f.write_text("x", encoding="utf-8")
    with pytest.raises(ValueError):
        run_fix_loop(f)


def test_resolve_target_rejects_root_and_escape(project):
    from scanner.fix_loop import _resolve_target

    for bad in (".", "", "../escape.md", "/etc/passwd"):
        with pytest.raises(ValueError):
            _resolve_target(project, bad)


def test_apply_never_clobbers_a_preexisting_file(project):
    sentinel = "FROM my-custom-base:1.2.3\n# critical hand-written build steps\n"
    (project / "Dockerfile").write_text(sentinel, encoding="utf-8")

    result = run_fix_loop(project, apply=True, license_=PRO)

    assert (project / "Dockerfile").read_text(encoding="utf-8") == sentinel
    assert "fix-configuration" not in result.scaffolded


def test_apply_proposal_refuses_overwrite_unit(project):
    from scanner.fix_loop import _apply_proposal

    (project / "MODEL_CARD.md").write_text("USER CONTENT — do not lose", encoding="utf-8")
    proposal = FixProposal(
        id="fix-x", dimension="tech_docs", article="Art. 11", title="t", rationale="r",
        fix_kind="deterministic", target_path="MODEL_CARD.md", content="GENERATED MODEL CARD",
        verification="v",
    )
    with pytest.raises(ValueError):
        _apply_proposal(project, proposal)
    assert (project / "MODEL_CARD.md").read_text(encoding="utf-8") == "USER CONTENT — do not lose"


def test_a_refused_write_is_reported_as_refused_not_as_a_regression(chatbot, monkeypatch):
    import scanner.fix_loop as fix_loop

    real_write = fix_loop._write

    def refuse_scaffolds(root, proposal, *, allow_replace):
        if proposal.action == "scaffold":
            raise OSError("disk full")
        return real_write(root, proposal, allow_replace=allow_replace)

    monkeypatch.setattr(fix_loop, "_write", refuse_scaffolds)
    result = run_fix_loop(chatbot, apply=True, profile="startup")

    assert result.scaffolded == [] and result.skipped_regressions == []
    assert len(result.refused) == FREE_SCAFFOLDS_PER_RUN
    assert set(result.refused.values()) == {"disk full"}


def test_use_llm_flag_ignored_for_compatibility(project):
    assert run_fix_loop(project, use_llm=True).llm_used is False


# ─── CLI ──────────────────────────────────────────────────────────────────


def test_cli_dry_run_json(project, capsys):
    before = _project_files(project)
    assert main([str(project), "--json", "--top", "3"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["project_name"] and "proposals" in payload
    assert payload["applied"] == [] and payload["scaffolded"] == []
    assert payload["tier"] == "free"
    assert _project_files(project) == before


def test_cli_markdown_says_what_each_proposal_is(chatbot, capsys):
    assert main([str(chatbot), "--profile", "startup"]) == 0
    out = capsys.readouterr().out
    assert "DRY-RUN" in out and "Free plan" in out
    assert "[needs a Pro license to apply]" in out
    assert "[starter file, planned]" in out
    assert "Regressions avoided" not in out


def test_cli_apply_reports_starter_files_waiting(chatbot, capsys):
    assert main([str(chatbot), "--apply", "--profile", "startup"]) == 0
    out = capsys.readouterr().out
    assert "Starter files written: 3" in out
    assert "## Starter files waiting for you" in out
    assert "starter file written (not evidence until completed)" in out


# ─── The plan covers every gap, not only what the tool can write ────────────

HAND_FIX_APP = '''"""Chat service."""
import requests
from fastapi import FastAPI
from openai import OpenAI

app = FastAPI()
client = OpenAI()


@app.post("/chat")
def chat(message: str) -> dict:
    requests.get("https://example.com/ping")
    reply = client.chat.completions.create(model="gpt-4o", messages=[{"role": "user", "content": message}])
    return {"reply": reply.choices[0].message.content}
'''


def _hand_fix_project(root: Path) -> Path:
    (root / "app.py").write_text(HAND_FIX_APP, encoding="utf-8")
    (root / "requirements.txt").write_text("fastapi\nopenai\nrequests\n", encoding="utf-8")
    (root / "Dockerfile").write_text("FROM python:3.12\nCOPY . .\nCMD [\"python\", \"app.py\"]\n", encoding="utf-8")
    return root


def test_every_open_gap_is_in_the_plan_as_a_fix_or_a_hand_fix(tmp_path: Path) -> None:
    """On legit-ai the plan had three starter files for twelve gaps."""
    from scanner import scan_project

    root = _hand_fix_project(tmp_path)
    scan = scan_project(root)
    result = run_fix_loop(root)

    closed_by_a_fix = {title for p in result.proposals if p.action == "fix" for title in p.closes}
    by_hand = {item.title for item in result.by_hand}
    gaps = {c.name for c in scan.components if c.compliance_impact == "gap"}
    assert gaps and gaps <= closed_by_a_fix | by_hand

    # The timeout has a real fix in the plan, so it is not also a chore for a person.
    assert "HTTP request missing explicit timeout=" in closed_by_a_fix
    assert "HTTP request missing explicit timeout=" not in by_hand

    docker = next(item for item in result.by_hand if item.title == "Missing USER directive")
    assert docker.where == "Dockerfile" and "non-root user" in docker.fix
    order = [item.priority for item in result.by_hand]
    assert order == sorted(order, key=["ship_now", "enterprise_deals", "later_2027"].index)


def test_hand_fixes_are_shown_in_the_markdown_and_the_concise_plan(tmp_path: Path) -> None:
    from scanner.agent_views import BY_HAND_LIMIT, remediation_summary
    from scanner.fix_loop import _render_markdown

    result = run_fix_loop(_hand_fix_project(tmp_path))
    markdown = _render_markdown(result, applied_mode=False)
    assert f"## Fixes to make by hand ({len(result.by_hand)})" in markdown
    assert "Missing USER directive" in markdown

    summary = remediation_summary(result)
    assert len(summary["by_hand"]) == min(len(result.by_hand), BY_HAND_LIMIT)
    assert set(summary["by_hand"][0]) == {"title", "where", "fix"}
    assert summary.get("by_hand_more", 0) == max(0, len(result.by_hand) - BY_HAND_LIMIT)


def test_a_project_outside_the_act_gets_no_hand_fixes(tmp_path: Path) -> None:
    (tmp_path / "tool.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    assert run_fix_loop(tmp_path).by_hand == []
