"""Package manager settings that decide how quickly a malicious release gets in.

Most poisoned releases are found and pulled within hours: LiteLLM 1.107.0 was
quarantined in under two (21 October 2026). A waiting period before new versions
are installed would have avoided it without anybody noticing.

Defaults differ, so a missing setting means different things (documentation of
each manager, read December 2026): npm and Bun wait for nothing unless told to,
pnpm waits a day, Yarn waits a day, uv waits for nothing. Only switching a
protection off is a gap; not having set one is a next step.
"""

from __future__ import annotations

import re
from typing import Any

from scanner.agent_files import CodingAgentFiles, parse_config
from scanner.analyzers._agent_common import as_dict, finding, line_of, listed
from scanner.analyzers._base import Finding, is_non_product_path

_NPMRC_LINE_RE = re.compile(r"^[ \t]*([\w-]+)[ \t]*=[ \t]*(\S*)", re.MULTILINE)
_NPM_OFF = {
    "dangerously-allow-all-scripts": ("true", "every package may run its install script"),
    "allow-git": ("all", "packages may pull code straight from a git address"),
    "allow-remote": ("all", "packages may pull code from any web address"),
}
_PNPM_OFF: dict[str, tuple[Any, str]] = {
    "dangerouslyAllowAllBuilds": (True, "every package may run its install script"),
    "strictDepBuilds": (False, "packages with unreviewed install scripts are let through"),
    "blockExoticSubdeps": (False, "packages may pull code from outside the registry"),
}
# A pnpm value this small was meant as days: pnpm counts minutes.
_PNPM_MINUTES_PER_HOUR = 60
_WAITS_FOR_NOTHING = {
    "package-lock.json": ("npm", "`min-release-age=7` in `.npmrc` (days)"),
    "npm-shrinkwrap.json": ("npm", "`min-release-age=7` in `.npmrc` (days)"),
    "bun.lock": ("Bun", "`minimumReleaseAge = 604800` under `[install]` in `bunfig.toml` (seconds)"),
    "bun.lockb": ("Bun", "`minimumReleaseAge = 604800` under `[install]` in `bunfig.toml` (seconds)"),
    "uv.lock": ("uv", '`exclude-newer = "1 week"` under `[tool.uv]` in `pyproject.toml`'),
}


def _read(path: str, text: str) -> tuple[list[tuple[str, str]], str]:
    """(protections switched off, the manager whose waiting period is set) for one file."""
    name = path.lower().rsplit("/", 1)[-1]
    off: list[tuple[str, str]] = []
    waits = ""
    if name == ".npmrc":
        values = {k.lower(): v.strip("\"'").lower() for k, v in _NPMRC_LINE_RE.findall(text)}
        off += [(k, why) for k, (bad, why) in _NPM_OFF.items() if values.get(k) == bad]
        age = values.get("min-release-age", "")
        if age == "0":
            off.append(("min-release-age", "the waiting period for new releases is off"))
        elif age.isdigit():
            waits = "npm"
        return off, waits
    if name not in {"pnpm-workspace.yaml", ".yarnrc.yml", "bunfig.toml", "uv.toml", "pyproject.toml"}:
        return off, waits
    data = as_dict(parse_config(path, text))
    if name == "pnpm-workspace.yaml":
        off += [(k, why) for k, (bad, why) in _PNPM_OFF.items() if data.get(k) is bad]
        age = data.get("minimumReleaseAge")
        if isinstance(age, int) and not isinstance(age, bool):
            if age == 0:
                off.append(("minimumReleaseAge", "the waiting period for new releases is off"))
            elif age < _PNPM_MINUTES_PER_HOUR:
                off.append(("minimumReleaseAge", f"pnpm counts minutes, so new releases wait only {age} minutes"))
            else:
                waits = "pnpm"
    elif name == ".yarnrc.yml":
        if data.get("enableScripts") is True:
            off.append(("enableScripts", "every package may run its install script"))
        age = data.get("npmMinimalAgeGate")
        if age is not None and re.fullmatch(r"0+\s*[a-z]*", str(age).strip()):
            off.append(("npmMinimalAgeGate", "the waiting period for new releases is off"))
        elif age:
            waits = "Yarn"
    elif name == "bunfig.toml":
        age = as_dict(data.get("install")).get("minimumReleaseAge")
        if age == 0 and age is not False:
            off.append(("minimumReleaseAge", "the waiting period for new releases is off"))
        elif age:
            waits = "Bun"
    else:
        settings = data if name == "uv.toml" else as_dict(as_dict(data.get("tool")).get("uv"))
        if settings.get("exclude-newer"):
            waits = "uv"
    return off, waits


def check_package_settings(files: CodingAgentFiles) -> list[Finding]:
    out: list[Finding] = []
    waiting: dict[str, str] = {}
    switched_off: set[str] = set()
    for path, text in sorted(files.texts.items()):
        if is_non_product_path(path):
            continue
        off, waits = _read(path, text)
        if waits:
            waiting.setdefault(waits, path)
        if off:
            switched_off.add(path)
            out.append(finding(
                id="cas-pkg-protection-off",
                title="Package manager protection against malicious releases is switched off",
                description=(
                    f"`{path}` sets {listed(k for k, _ in off)}: {'; '.join(why for _, why in off)}. Coding agents "
                    "install packages often, and a poisoned release runs with the developer's access. Remove the line, "
                    "or allow the one package that needs it by name."
                ),
                path=path,
                impact="gap",
                dims=["supply_chain", "security"],
                severity="medium",
                line=line_of(text, off[0][0]),
                evidence=off[0][0],
            ))
    if waiting:
        out.append(finding(
            id="cas-pkg-waiting-period",
            title="New package releases wait before they are installed",
            description=f"A waiting period is set for {', '.join(sorted(waiting))}, so a poisoned release has time to be found first.",
            path=next(iter(waiting.values())),
            impact="positive",
            dims=["supply_chain"],
            evidence=", ".join(sorted(waiting)),
        ))
    missing: dict[str, tuple[str, str]] = {}
    for lock in files.lock_files:
        manager, setting = _WAITS_FOR_NOTHING.get(lock.lower().rsplit("/", 1)[-1], ("", ""))
        if manager and manager not in waiting and not is_non_product_path(lock):
            missing.setdefault(manager, (lock, setting))
    if missing:
        out.append(finding(
            id="cas-pkg-no-waiting-period",
            title="New package releases are installed the moment they appear",
            description=(
                "Poisoned releases are usually found within hours, so waiting a week avoids most of them. "
                + " ".join(f"For {manager}, set {setting}." for manager, (_lock, setting) in sorted(missing.items()))
            ),
            path=next(iter(missing.values()))[0],
            impact="neutral",
            dims=["supply_chain"],
            evidence=", ".join(sorted(missing)),
        ))
    return out
