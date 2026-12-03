"""Offline license keys: what is accepted, what is refused, and where a key may live.

The suite never uses the real signing key: the ``issue_license`` fixture signs
with a throwaway key and points the engine at its public half.
"""

from __future__ import annotations

import base64
import json
import sys
from datetime import date
from pathlib import Path

import pytest

from scanner import cli, licensing
from scanner.licensing import License, LicenseError, current_license, parse_key, save_key, upgrade_hint

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import license_tool  # noqa: E402


def test_the_shipped_public_key_is_a_real_ed25519_key() -> None:
    assert licensing._PUBLIC_KEYS, "no public key: every license would be refused"
    for encoded in licensing._PUBLIC_KEYS:
        assert len(base64.b64decode(encoded)) == 32, "not a raw Ed25519 public key"


def test_no_private_key_material_is_in_the_repository() -> None:
    root = Path(__file__).resolve().parent.parent
    for folder in ("scanner", "scripts", "commands", "skills", "docs"):
        for path in (root / folder).rglob("*"):
            if path.is_file() and path.suffix in {".py", ".md", ".json", ".toml", ".pem", ".key"}:
                assert "PRIVATE KEY" not in path.read_text(encoding="utf-8", errors="replace"), path


# ─── Accepting and refusing keys ────────────────────────────────────────────


def test_a_signed_key_grants_its_tier(issue_license) -> None:
    pro = parse_key(issue_license("pro", licensee="Acme GmbH", expires="2099-01-01"))
    assert (pro.tier, pro.licensee, pro.expires) == ("pro", "Acme GmbH", "2099-01-01")
    assert pro.allows("apply_real_fixes") and pro.allows("unlimited_scaffolds")
    assert not pro.allows("fix_receipts") and not pro.allows("ci_gate")

    team = parse_key(issue_license("team"))
    assert all(team.allows(feature) for feature in licensing.FEATURES)
    assert team.expires == "", "a key may have no expiry"


def test_free_plan_unlocks_nothing_paid() -> None:
    assert not any(License().allows(feature) for feature in licensing.FEATURES)
    assert not License().allows("a_feature_added_later"), "unknown features default to locked"


def test_expiry_is_inclusive_of_the_last_day(issue_license) -> None:
    key = issue_license("pro", expires="2027-06-30")
    assert parse_key(key, today=date(2027, 6, 30)).tier == "pro"
    with pytest.raises(LicenseError, match="expired on 2027-06-30"):
        parse_key(key, today=date(2027, 7, 1))


def test_a_tampered_key_is_refused(issue_license) -> None:
    key = issue_license("pro")
    prefix, payload, signature = key.split(".")
    body = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    body["t"] = "team"  # upgrade yourself
    forged_payload = base64.urlsafe_b64encode(json.dumps(body).encode()).rstrip(b"=").decode()
    with pytest.raises(LicenseError, match="signature does not match"):
        parse_key(f"{prefix}.{forged_payload}.{signature}")


def test_a_key_signed_by_someone_else_is_refused(issue_license, monkeypatch) -> None:
    key = issue_license("team")
    other = license_tool.Ed25519PrivateKey.generate()
    monkeypatch.setattr(licensing, "_PUBLIC_KEYS", (license_tool.public_key_text(other),))
    with pytest.raises(LicenseError, match="signature does not match"):
        parse_key(key)


@pytest.mark.parametrize(
    "bad",
    ["", "   ", "not-a-key", "AFH1.only-two", "AFH2.a.b", "AFH1.!!!.###", "AFH1." + "A" * 3000 + ".sig"],
)
def test_malformed_keys_are_refused_with_a_reason(bad: str, issue_license) -> None:
    with pytest.raises(LicenseError) as excinfo:
        parse_key(bad)
    reason = str(excinfo.value)
    assert reason, "a refusal always says why"
    if len(bad.strip()) > 8:
        assert bad.strip() not in reason, "the key itself is never echoed back"


def test_a_placeholder_public_key_verifies_nothing(issue_license, monkeypatch) -> None:
    key = issue_license("pro")
    monkeypatch.setattr(licensing, "_PUBLIC_KEYS", ("REPLACE_WITH_PUBLIC_KEY",))
    with pytest.raises(LicenseError):
        parse_key(key)


# ─── Where the key is read from ─────────────────────────────────────────────


def test_no_key_means_the_free_plan() -> None:
    license_ = current_license()
    assert (license_.tier, license_.source, license_.problem) == ("free", "none", "")
    assert license_.summary() == "Free plan"


def test_environment_key_wins_over_the_saved_one(issue_license, monkeypatch) -> None:
    monkeypatch.setattr(licensing, "_stored_key", lambda: issue_license("pro"))
    assert current_license().source == "user-config"
    monkeypatch.setenv(licensing.ENV_VAR, issue_license("team"))
    in_effect = current_license()
    assert (in_effect.tier, in_effect.source) == ("team", "env")


def test_a_bad_key_falls_back_to_free_and_says_why(monkeypatch) -> None:
    monkeypatch.setenv(licensing.ENV_VAR, "AFH1.e30.AAAA")
    in_effect = current_license()
    assert in_effect.tier == "free" and in_effect.source == "env"
    assert "signature does not match" in in_effect.problem
    assert "license not accepted" in in_effect.summary()
    assert "AFH1" not in in_effect.summary(), "the key itself is never echoed"


def test_save_key_writes_the_user_config_and_keeps_other_settings(issue_license, monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    config = tmp_path / "antifragile-harness.toml"
    config.write_text('[scanner]\nmode = "assisted"\n\n[license]\nkey = "old"\n', encoding="utf-8")

    path, saved = save_key(issue_license("pro"))
    assert path == config and saved.tier == "pro" and saved.source == "user-config"
    text = config.read_text(encoding="utf-8")
    assert 'mode = "assisted"' in text and text.count("[license]") == 1 and '"old"' not in text

    with pytest.raises(LicenseError):
        save_key("AFH1.e30.AAAA")
    assert config.read_text(encoding="utf-8") == text, "a refused key changes nothing"


def test_a_key_in_a_project_file_is_never_used(issue_license, tmp_path, monkeypatch) -> None:
    """Keys live in the environment or the user's own config, so they cannot be committed."""
    (tmp_path / ".antifragile-harness.toml").write_text(
        f'[license]\nkey = "{issue_license("team")}"\n', encoding="utf-8"
    )
    monkeypatch.chdir(tmp_path)
    assert current_license().tier == "free"


def test_upgrade_hint_is_one_plain_sentence_without_links() -> None:
    hint = upgrade_hint(["apply_real_fixes", "unlimited_scaffolds", "fix_receipts"])
    assert hint.count("Activate one with") == 1
    assert "A Pro license unlocks" in hint and "A Team license unlocks" in hint
    assert "http" not in hint
    assert upgrade_hint([]) == ""
    problem = upgrade_hint("ci_gate", License(problem="the license expired on 2026-01-01"))
    assert "expired on 2026-01-01" in problem


# ─── CLI ────────────────────────────────────────────────────────────────────


def test_cli_license_shows_the_plan_in_effect(issue_license, monkeypatch, capsys) -> None:
    assert cli.main(["--license"]) == 0
    assert json.loads(capsys.readouterr().out)["tier"] == "free"

    monkeypatch.setenv(licensing.ENV_VAR, issue_license("team", licensee="Acme"))
    assert cli.main(["--license"]) == 0
    shown = json.loads(capsys.readouterr().out)
    assert shown["summary"] == "Team license for Acme"
    assert "ci_gate" in shown["unlocked"]


def test_cli_activate_saves_a_good_key_and_refuses_a_bad_one(issue_license, monkeypatch, tmp_path, capsys) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    assert cli.main(["--activate", "AFH1.e30.AAAA"]) == 2
    assert "not accepted" in capsys.readouterr().err
    assert not (tmp_path / "antifragile-harness.toml").exists()

    key = issue_license("pro", licensee="Acme")
    assert cli.main(["--activate", key]) == 0
    out = capsys.readouterr().out
    assert "Pro license for Acme" in out and key not in out
    assert key in (tmp_path / "antifragile-harness.toml").read_text(encoding="utf-8")


def _blocker_project(root: Path) -> Path:
    (root / "app.py").write_text(
        "from openai import OpenAI\nclient = OpenAI()\n\n\ndef chat(m):\n"
        "    return client.chat.completions.create(model='gpt-4o-mini', messages=[{'role': 'user', 'content': m}])\n",
        encoding="utf-8",
    )
    return root


def test_cli_gate_needs_a_team_license(tmp_path, capsys) -> None:
    assert cli.main([str(_blocker_project(tmp_path)), "--gate"]) == 2
    assert "Team license unlocks the CI gate" in capsys.readouterr().err


def test_cli_gate_fails_on_ship_blockers_and_passes_when_clean(issue_license, monkeypatch, tmp_path, capsys) -> None:
    monkeypatch.setenv(licensing.ENV_VAR, issue_license("team"))
    blocked = tmp_path / "blocked"
    blocked.mkdir()
    _blocker_project(blocked)

    assert cli.main([str(blocked), "--gate", "--markdown"]) == 1
    captured = capsys.readouterr()
    assert "gate failed" in captured.err and "fix-before-shipping" in captured.err
    assert captured.out.startswith("# EU AI Act Scan"), "the report is still printed"

    clean = tmp_path / "clean"
    clean.mkdir()
    (clean / "hello.py").write_text("print('hi')\n", encoding="utf-8")
    assert cli.main([str(clean), "--gate", "--markdown"]) == 0
    assert "gate passed" in capsys.readouterr().err


def test_cli_gate_new_gaps_compares_with_the_baseline(issue_license, monkeypatch, tmp_path, capsys) -> None:
    monkeypatch.setenv(licensing.ENV_VAR, issue_license("team"))
    project = tmp_path / "proj"
    project.mkdir()
    _blocker_project(project)
    baseline = tmp_path / "baseline.json"

    assert cli.main([str(project), "--gate", "new-gaps"]) == 2, "needs --diff-baseline"
    capsys.readouterr()
    assert cli.main([str(project), "--save-baseline", str(baseline)]) == 0
    capsys.readouterr()
    assert cli.main([str(project), "--diff-baseline", str(baseline), "--gate", "new-gaps"]) == 0

    (project / ".env").write_text("X=1\n", encoding="utf-8")
    capsys.readouterr()
    assert cli.main([str(project), "--diff-baseline", str(baseline), "--gate", "new-gaps"]) == 1
    assert ".env file not in .gitignore" in capsys.readouterr().err


# ─── Vendor tool ────────────────────────────────────────────────────────────


def test_license_tool_issues_keys_the_engine_accepts(tmp_path, monkeypatch) -> None:
    key_path = tmp_path / "signing-key.pem"
    private_key = license_tool.generate_key(key_path)
    with pytest.raises(FileExistsError):
        license_tool.generate_key(key_path)
    assert "PRIVATE KEY" in key_path.read_text(encoding="ascii")

    monkeypatch.setattr(licensing, "_PUBLIC_KEYS", (license_tool.public_key_text(private_key),))
    key = license_tool.issue(license_tool.load_key(key_path), tier="team", licensee="Acme", expires="2099-12-31")
    accepted = parse_key(key)
    assert (accepted.tier, accepted.licensee, accepted.expires) == ("team", "Acme", "2099-12-31")
    assert accepted.license_id.startswith("lic_")


def test_license_tool_cli_round_trip(tmp_path, monkeypatch, capsys) -> None:
    key_path = tmp_path / "k.pem"
    assert license_tool.main(["keygen", "--key", str(key_path)]) == 0
    public = capsys.readouterr().out.strip().splitlines()[-1]
    monkeypatch.setattr(licensing, "_PUBLIC_KEYS", (public,))

    assert license_tool.main(["issue", "--tier", "pro", "--licensee", "Acme", "--days", "30", "--key", str(key_path)]) == 0
    key = capsys.readouterr().out.strip()
    assert license_tool.main(["verify", key]) == 0
    assert "Pro license for Acme" in capsys.readouterr().out
    assert license_tool.main(["verify", key + "x"]) == 2
    assert license_tool.main(["keygen", "--key", str(key_path)]) == 2, "never overwrites a signing key"
