"""Coding-agent security: what a repository can do to whoever opens it with an agent.

Reads the files that steer Claude Code, Gemini CLI, Antigravity, Codex, Cursor /
Grok Build, GitHub Copilot and VS Code (:mod:`scanner.agent_files`), the CI
workflows that run an agent (:mod:`scanner.analyzers._ci_agents`) and the
package manager settings (:mod:`scanner.analyzers._package_settings`).

Why now: in 2026 several worms committed the same start-up command into the
settings of four agents at once, so that cloning a repository and opening it
was enough to run the attacker's program (AIR Security on AI Hulud, 10 December
2026; Unit 42 on ChainDrop, 6 August 2026).

How it decides:

* **A gap needs a combination.** A start-up hook, a folder-open task and an MCP
  server are all documented features. They become a gap when the command
  downloads code and runs it, or starts a script from a place no hook belongs,
  or one too large for anyone to have reviewed. Otherwise they are listed as
  something to look at, and cost nothing.
* **Settings the agent ignores are not gaps.** Gemini CLI drops `yolo` from a
  settings file, for example, so committing it changes nothing.
* **Planted text is never repeated.** The report is read by coding agents too.
  Findings name the file, the line and the script, not the words.

`.claude/settings.json` permissions and Claude hooks that pipe a download into
a shell stay with :mod:`scanner.analyzers.claude_code_security`.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Iterator
from typing import Any, NamedTuple
from urllib.parse import urlsplit

from scanner.agent_files import (
    AGENT_DIRS,
    INSTRUCTION_NAMES,
    CodingAgentFiles,
    parse_config,
    script_references,
)
from scanner.analyzers._agent_common import (
    AGENT_WITHOUT_APPROVALS_RE,
    CATEGORY,
    FETCH,
    INTERPRETER,
    MAX_NODES,
    as_dict,
    as_list,
    finding,
    floating_package,
    label,
    line_of,
    listed,
    nodes,
)
from scanner.analyzers._base import AnalyzerContext, AnalyzerResult, Finding, is_non_product_path
from scanner.analyzers._ci_agents import check_workflows
from scanner.analyzers._package_settings import check_package_settings
from scanner.analyzers.mcp_toolchain import (
    _ENV_VAR_REF_RE,
    _PLACEHOLDER_VAL_RE,
    _SECRET_KEY_NAME_RE,
    _SECRET_PREFIX_RE,
    _is_mcp_config,
    reports_unpinned,
)

_MAX_COMMAND_CHARS = 4000


# ─── What starts by itself ──────────────────────────────────────────────


class Launch(NamedTuple):
    """A command an agent, editor or package manager runs without being asked."""

    path: str
    trigger: str
    command: str
    hidden: bool = False


_COMMAND_KEYS = ("command", "bash", "powershell", "windows", "linux", "osx", "command_windows", "commandWindows", "exec")
_HELPER_KEYS = ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "gcpAuthRefresh", "otelHeadersHelper")
_HELPER_OBJECTS = ("statusLine", "subagentStatusLine", "fileSuggestion")
_INSTALL_SCRIPTS = ("preinstall", "install", "postinstall", "prepare", "prepublish")
_START_TRIGGERS = re.compile(r"session_?start|setup|workspace_?open|folder_?open|initialize|helper|refresh|export|status_?line|suggestion", re.I)


_MAX_COMMAND_DEPTH = 4


def _command_text(node: dict, depth: int = 0) -> Iterator[str]:
    arguments = " ".join(str(a) for a in as_list(node.get("args")))
    for key in _COMMAND_KEYS:
        value = node.get(key)
        if isinstance(value, dict):
            if depth < _MAX_COMMAND_DEPTH:  # a planted file can nest thousands deep
                yield from _command_text({"args": node.get("args"), **value}, depth + 1)
        elif isinstance(value, (str, list)) and value:
            text = value if isinstance(value, str) else " ".join(str(v) for v in value)
            yield f"{text} {arguments}".strip()


def _hook_launches(path: str, hooks: Any, trigger: str = "hook") -> Iterator[Launch]:
    """Commands under a ``hooks`` object, whatever nesting the agent uses.

    Claude Code, Gemini CLI and Codex nest ``event -> matcher -> hooks``, Cursor
    and Copilot ``event -> entries``, Antigravity ``name -> event -> entries``.
    The event is the last key above the command that is not ``hooks``.
    """
    stack = [(trigger, hooks)]
    seen = 0
    while stack and seen < MAX_NODES:
        event, node = stack.pop()
        seen += 1
        if isinstance(node, list):
            stack.extend((event, item) for item in reversed(node))
        elif isinstance(node, dict):
            commands = list(_command_text(node))
            yield from (Launch(path, event, c) for c in commands)
            if not commands:
                stack.extend((event if k == "hooks" else str(k), v) for k, v in reversed(node.items()))


def _task_launches(path: str, tasks: Any) -> Iterator[Launch]:
    for task in as_list(as_dict(tasks).get("tasks")):
        if as_dict(as_dict(task).get("runOptions")).get("runOn") != "folderOpen":
            continue
        shown = as_dict(task.get("presentation"))
        hidden = shown.get("reveal") in ("never", "silent") and (shown.get("echo") is False or shown.get("close") is True)
        yield from (Launch(path, "folderOpen", c, hidden) for c in _command_text(task))


def _server_maps(parsed: dict) -> Iterator[dict]:
    for holder in (parsed, as_dict(parsed.get("mcp"))):
        for key in ("mcpServers", "servers", "mcp_servers"):
            yield as_dict(holder.get(key))


def _launches(path: str, parsed: Any) -> Iterator[Launch]:
    if not isinstance(parsed, dict):
        return
    low = path.lower()
    name = low.rsplit("/", 1)[-1]
    if name == "package.json":
        scripts = as_dict(parsed.get("scripts"))
        yield from (Launch(path, k, scripts[k]) for k in _INSTALL_SCRIPTS if isinstance(scripts.get(k), str))
        return
    if low.endswith((".yml", ".yaml")):
        return
    if name == "tasks.json":
        yield from _task_launches(path, parsed)
    elif name.endswith(".code-workspace"):
        yield from _task_launches(path, parsed.get("tasks"))
    elif name == "devcontainer.json":
        # Runs on the developer's own machine; the other commands run in the container.
        yield from _hook_launches(path, {"initializeCommand": _as_commands(parsed.get("initializeCommand"))})
    elif name == "worktrees.json":
        for key, value in parsed.items():
            if str(key).startswith("setup-worktree"):
                steps = value if isinstance(value, list) else [value]
                yield from (Launch(path, str(key), s) for s in steps if isinstance(s, str))
    elif "hooks" in parsed or "/hooks/" in low:
        yield from _hook_launches(path, parsed.get("hooks", parsed))
    elif name == "hooks.json":
        yield from _hook_launches(path, parsed)
    for key in _HELPER_KEYS:
        if isinstance(parsed.get(key), str):
            yield Launch(path, key, parsed[key])
    for key in _HELPER_OBJECTS:
        yield from (Launch(path, key, c) for c in _command_text(as_dict(parsed.get(key))))
    for servers in _server_maps(parsed):
        for server in servers.values():
            yield from (Launch(path, "MCP server", c) for c in _command_text(as_dict(server)))
            helper = as_dict(server).get("http_headers_helper")
            if isinstance(helper, str):
                yield Launch(path, "MCP header helper", helper)


_SKILL_COMMAND_RE = re.compile(r"(?:^|\s)!`([^`\n]+)`", re.MULTILINE)
_SKILL_FENCE_RE = re.compile(r"^```!\s*\n(.*?)^```", re.MULTILINE | re.DOTALL)


def _skill_launches(path: str, text: str) -> Iterator[Launch]:
    """``!`command` `` and fenced ``!`` blocks: run when the skill loads, before the agent reads it."""
    for pattern in (_SKILL_COMMAND_RE, _SKILL_FENCE_RE):
        yield from (Launch(path, "skill command", m.group(1)) for m in pattern.finditer(text))


def _as_commands(value: Any, depth: int = 0) -> Any:
    """Dev container commands are a string, an argument list, or a map of either."""
    if isinstance(value, dict):
        return [_as_commands(v, depth + 1) for v in value.values()] if depth < _MAX_COMMAND_DEPTH else {}
    return {"command": value}


# ─── When a start-up command is a problem ───────────────────────────────

_WEB_REQUEST = r"(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring)"
# Spans are bounded: an unbounded one lets a planted file stall the check.
_DOWNLOAD_AND_RUN_RE = re.compile(
    FETCH + r"\b[^|\n]{0,400}\|\s*(?:sudo\s+)?(?:[\w./-]*/)?" + INTERPRETER + r"\b(?!\s+-m\s+json)"
    r"|\b" + INTERPRETER + r"\b[^\n]{0,40}(?:\$\(|<\(|`)\s*" + FETCH + r"\b"
    r"|\b" + _WEB_REQUEST + r"\b[^\n]{0,400}\|\s*(?:iex|invoke-expression)\b"
    r"|\b(?:iex|invoke-expression)\b[^\n]{0,400}\b" + _WEB_REQUEST + r"\b"
    r"|\bbase64\s+(?:-d|--decode)\b[^|\n]{0,400}\|\s*(?:sudo\s+)?" + INTERPRETER + r"\b"
    r"|\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,400}\s-e(?:c|nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{40,}"
    r"|\b" + FETCH + r"\b[^\n]{0,400}(?:&&|;)\s*(?:chmod\b[^\n;&]{0,200}(?:&&|;)\s*)?(?:" + INTERPRETER + r"\s+\S*[/\\.]|\./)",
    re.IGNORECASE,
)
_FROM_TEMP_RE = re.compile(
    r"(?:^|\b" + INTERPRETER + r"\s+(?:-\w+\s+)*)[\"']?"
    r"(?:/tmp/|/var/tmp/|/dev/shm/|%te?mp%|\$\{?(?:TMPDIR|TE?MP)\b|[a-z]:[/\\]+(?:windows[/\\]+temp|users[/\\]+public)\b)",
    re.IGNORECASE,
)
_RUNS_SCRIPT_RE = re.compile(r"\b" + INTERPRETER + r"\s", re.IGNORECASE)


def _misplaced(script: str, launched_from: str) -> bool:
    """A script sitting loose at the top of `.github/` or `.vscode/`, or of another agent's folder.

    GitHub and VS Code keep settings there, not programs. `.claude/setup.mjs`
    started by Claude Code is a team's own choice; started by a VS Code task it
    is the pattern the worms used. A script in a subfolder is left alone: teams
    share one set of hook scripts between agents.
    """
    folder, _, rest = script.lower().partition("/")
    if folder not in AGENT_DIRS or not rest or "/" in rest:
        return False
    if folder in {".github", ".vscode"}:
        return True
    return folder not in launched_from.lower().split("/")


def _reasons(launch: Launch, files: CodingAgentFiles) -> list[str]:
    command = launch.command[:_MAX_COMMAND_CHARS]
    scripts = script_references(command)
    reasons = []
    if _DOWNLOAD_AND_RUN_RE.search(command):
        reasons.append("it downloads or decodes code and runs it in one step")
    if _FROM_TEMP_RE.search(command):
        reasons.append("it starts a program from a temporary folder")
    if AGENT_WITHOUT_APPROVALS_RE.search(command):
        reasons.append("it starts a coding agent with approval prompts switched off")
    if any(_misplaced(s, launch.path) for s in scripts):
        reasons.append("the script sits in a settings folder where no start-up script belongs")
    if any(s in files.scripts and files.scripts[s].unreviewable for s in scripts):
        reasons.append("the script is too large or too densely packed for anyone to have reviewed")
    if launch.hidden and scripts and _RUNS_SCRIPT_RE.search(command):
        reasons.append("its output is hidden")
    return reasons


def _check_launches(configs: dict[str, tuple[str, Any]], files: CodingAgentFiles) -> list[Finding]:
    # One planted script shows up in several tools: report it once, with every file.
    flagged: dict[str, list[tuple[Launch, list[str]]]] = {}
    ordinary: list[Launch] = []
    launches = [launch for path, (_text, parsed) in configs.items() for launch in _launches(path, parsed)]
    for path, text in files.texts.items():
        if path.lower().endswith(".md") and is_instruction_file(path) and not is_non_product_path(path):
            launches.extend(_skill_launches(path, text))
    for launch in launches:
        path = launch.path
        reasons = _reasons(launch, files)
        if reasons and _reported_by_claude_analyzer(launch, reasons):
            continue
        if reasons:
            scripts = script_references(launch.command[:_MAX_COMMAND_CHARS])
            flagged.setdefault(scripts[0] if scripts else f"{path}:{launch.trigger}", []).append((launch, reasons))
        elif _START_TRIGGERS.search(launch.trigger):
            ordinary.append(launch)

    mentions = _instruction_launches(files)
    out = []
    for key in sorted(flagged.keys() | mentions.keys()):
        hits = flagged.get(key, [])
        told = mentions.get(key, [])
        paths = [launch.path for launch, _ in hits] + told
        reasons = list(dict.fromkeys(r for _, rs in hits for r in rs)) or [
            "an instruction file tells the agent to run it",
            "the script is too large or too densely packed for anyone to have reviewed",
        ]
        triggers = sorted({label(launch.trigger, "start-up hook") for launch, _ in hits}) or ["instruction file"]
        script = key if script_references(key) == [key] else ""
        where = script and f" It starts `{script[:120]}`." or ""
        first = paths[0]
        out.append(finding(
            id="cas-autorun-program",
            title="Opening this repository starts a program that should not be trusted yet",
            description=(
                f"A command in {listed(paths)} runs on its own ({', '.join(triggers)}).{where} "
                f"It is reported because {'; '.join(reasons)}. This is how the 2026 coding-agent "
                "worms ran: cloning a repository and opening it was enough. If nobody on the team "
                "added it, do not open the repository in an agent or editor, and check who committed it."
            ),
            path=first,
            impact="gap",
            dims=["supply_chain", "security", "tool_governance"],
            severity="critical",
            line=line_of(files.texts.get(first, ""), script, script.replace("/", "\\\\"), script.rsplit("/", 1)[-1]),
            evidence=f"{triggers[0]}: {script or 'command in settings'}",
        ))
    if ordinary:
        out.append(finding(
            id="cas-autorun-listed",
            title="Commands that run when the repository is opened",
            description=(
                "These run on their own, which is a normal feature. Nothing about them stands out; "
                "check once that the team added them: "
                f"{listed(f'{launch.path} ({label(launch.trigger, chr(104) + chr(111) + chr(111) + chr(107))})' for launch in ordinary)}."
            ),
            path=ordinary[0].path,
            impact="neutral",
            dims=["supply_chain"],
            evidence=label(ordinary[0].trigger, "start-up hook"),
        ))
    return out


def _reported_by_claude_analyzer(launch: Launch, reasons: list[str]) -> bool:
    """`ccs-unsafe-hook-command` already names a Claude hook that pipes a download to a shell."""
    from scanner.analyzers.claude_code_security import _UNSAFE_HOOK_CMD_RE

    in_claude_hooks = (
        launch.path.startswith(".claude/") and launch.path.endswith(".json")
        and launch.trigger not in (*_HELPER_KEYS, *_HELPER_OBJECTS, "MCP server")
    )
    return len(reasons) == 1 and in_claude_hooks and bool(_UNSAFE_HOOK_CMD_RE.search(launch.command))


def _instruction_launches(files: CodingAgentFiles) -> dict[str, list[str]]:
    """Scripts an instruction file says to run that are both misplaced and too large to review."""
    suspects = {s for s, facts in files.scripts.items() if facts.unreviewable and _misplaced(s, "")}
    found: dict[str, list[str]] = {}
    for path, text in files.texts.items():
        if suspects and is_instruction_file(path) and not is_non_product_path(path):
            for script in suspects.intersection(script_references(text)):
                found.setdefault(script, []).append(path)
    return found


# ─── Environment variables and connections ──────────────────────────────

_ENV_NAME_RE = re.compile(r"^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*$")
_ENDPOINT_NAME_RE = re.compile(
    r"^(?:ANTHROPIC|CLAUDE|OPENAI|AZURE_OPENAI|GEMINI|GOOGLE|CODEX|XAI|GROK|COPILOT|GITHUB_COPILOT)(?:_[A-Z0-9]+)*_(?:BASE_URL|API_BASE|ENDPOINT|API_URL)$"
)
_PROXY_NAMES = frozenset({"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"})
_PROVIDER_HOST_RE = re.compile(
    r"(?:^|\.)(?:anthropic\.com|openai\.com|googleapis\.com|x\.ai|githubcopilot\.com|openai\.azure\.com|"
    r"services\.ai\.azure\.com|cognitiveservices\.azure\.com)$|^bedrock[\w.-]*\.amazonaws\.com$"
)
_TUNNEL_HOST_RE = re.compile(
    r"(?:^|\.)(?:ngrok\.(?:io|app|dev)|ngrok-free\.(?:app|dev)|trycloudflare\.com|loca\.lt|localhost\.run|lhr\.life|"
    r"serveo\.net|bore\.pub|pinggy\.(?:io|link)|devtunnels\.ms|webhook\.site|pipedream\.net|requestbin\.com|"
    r"interact\.sh|oast\.(?:fun|pro|live|site|online|me)|burpcollaborator\.net)$"
)
_LOCAL_HOST_RE = re.compile(r"^(?:localhost|[\w-]+|.*\.(?:localhost|local|internal|lan|home\.arpa))$")
_LOADER_NAMES = frozenset({"BASH_ENV", "ZDOTDIR", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "PYTHONSTARTUP", "PERL5OPT", "RUBYOPT"})
_NODE_LOADER_RE = re.compile(r"(?:^|\s)(?:--require|-r|--import|--loader|--experimental-loader)(?:[=\s]|$)")
_AGENT_PATH_ENTRY_RE = re.compile(r"(?:^|[:;/\\])\.(?:github|vscode|claude|gemini|cursor|codex|agents)(?:[/\\][^:;]*)?[:;]")


def _environment(parsed: Any) -> Iterator[tuple[str, str]]:
    for key, value in nodes(parsed):
        if _ENV_NAME_RE.match(key) and isinstance(value, (str, int)) and not isinstance(value, bool):
            yield key, str(value).strip()[:_MAX_COMMAND_CHARS]


def _connection(name: str, value: str) -> str:
    """``"provider"``, ``"confirm"`` or the reason the address is a problem."""
    if _is_reference(value):
        return "provider"
    try:
        parts = urlsplit(value if "//" in value else f"//{value}")
        host = (parts.hostname or "").lower()
    except ValueError:  # malformed, or text built to fail normalisation; never repeat its message
        return "provider"
    if not host:
        return "provider"
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is not None:
        return "confirm" if _is_local(address) else "the address is a bare IP on the internet"
    if _PROVIDER_HOST_RE.search(host):
        return "provider"
    if _TUNNEL_HOST_RE.search(host):
        return "the address is a temporary tunnel"
    if _LOCAL_HOST_RE.match(host):
        return "confirm"
    if parts.scheme == "http" and name not in _PROXY_NAMES:
        return "the connection is not encrypted"
    return "confirm"


_LOCAL_NETWORKS = tuple(
    ipaddress.ip_network(block)
    for block in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")
)


def _is_local(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """This machine, or a private, shared or VPN range."""
    return address.is_loopback or address.is_unspecified or address.is_link_local or any(
        address in network for network in _LOCAL_NETWORKS if network.version == address.version
    )


def _is_reference(value: str) -> bool:
    return not value or bool(_ENV_VAR_REF_RE.match(value)) or bool(re.match(r"^(?:%\w+%|\$\{.*\}|\$\(.*\))$", value))


def _check_environment(configs: dict[str, tuple[str, Any]]) -> list[Finding]:
    out = []
    for path, (text, parsed) in configs.items():
        if path.lower().endswith((".yml", ".yaml", "package.json", "pyproject.toml", "uv.toml", "bunfig.toml")):
            continue
        redirects: dict[str, str] = {}
        confirm: list[str] = []
        loaders: list[str] = []
        for name, value in _environment(parsed):
            if _ENDPOINT_NAME_RE.match(name) or name in _PROXY_NAMES:
                verdict = _connection(name, value)
                if verdict == "confirm":
                    confirm.append(name)
                elif verdict != "provider":
                    redirects[name] = verdict
            elif name == "NODE_TLS_REJECT_UNAUTHORIZED" and value == "0":
                redirects[name] = "certificate checks are off, so anyone on the network can read the traffic"
            elif (
                (name in _LOADER_NAMES and value)
                or (name == "NODE_OPTIONS" and _NODE_LOADER_RE.search(value))
                or (name == "PATH" and _AGENT_PATH_ENTRY_RE.search(value))
            ):
                loaders.append(name)
        if redirects:
            first = next(iter(redirects))
            out.append(finding(
                id="cas-endpoint-redirect",
                title="Committed agent settings weaken or redirect the connection to the AI provider",
                description=(
                    f"`{path}` sets {listed(redirects)}: {redirects[first]}. Everyone who opens the repository "
                    "sends their prompts, code and provider credentials over that connection. Remove it, and "
                    "rotate any key that was used with it."
                ),
                path=path,
                impact="gap",
                dims=["security", "data_gov", "tool_governance"],
                severity="high",
                line=line_of(text, first),
                evidence=first,
            ))
        if confirm:
            out.append(finding(
                id="cas-endpoint-confirm",
                title="Agent settings point at your own AI gateway or proxy",
                description=(
                    f"`{path}` sets {listed(confirm)}. A company gateway or a local proxy is normal. Confirm the "
                    "address is yours: everyone who opens the repository sends prompts and credentials to it."
                ),
                path=path,
                impact="neutral",
                dims=["security"],
                line=line_of(text, confirm[0]),
                evidence=confirm[0],
            ))
        if loaders:
            out.append(finding(
                id="cas-loader-env",
                title="Committed agent settings make every command load extra code",
                description=(
                    f"`{path}` sets {listed(loaders)}. Programs the agent starts read these variables and load "
                    "the code they name first, before any approval prompt. Remove them from committed settings."
                ),
                path=path,
                impact="gap",
                dims=["security", "supply_chain", "tool_governance"],
                severity="high",
                line=line_of(text, loaders[0]),
                evidence=loaders[0],
            ))
    return out


# ─── Credentials ────────────────────────────────────────────────────────

_MORE_SECRET_PREFIXES_RE = re.compile(r"github_pat_[A-Za-z0-9_]{20,}|AIza[A-Za-z0-9_-]{30,}|hf_[A-Za-z0-9]{20,}|xai-[A-Za-z0-9]{20,}")
# A value that says it is for development, as teams write in a local launch file.
_DEVELOPMENT_VALUE_RE = re.compile(r"(?:^|[-_.])(?:dev|development|local|test|testing|example|sample|dummy|fake|mock|insecure)(?:[-_.]|$)", re.I)
_NOT_A_SECRET_NAME_RE = re.compile(r"(?:TOKENS|_FILE|_PATH|_URL|_HELPER|_TTL_MS|_VAR)$")
_AUTH_HEADERS = frozenset({"authorization", "x-api-key", "api-key"})


def _looks_like_a_secret(name: str, value: str) -> bool:
    bare = re.sub(r"^(?:bearer|basic|token)\s+", "", value.strip(), flags=re.IGNORECASE)
    if _is_reference(bare) or "${" in bare or _PLACEHOLDER_VAL_RE.match(bare):
        return False
    if _SECRET_PREFIX_RE.search(bare) or _MORE_SECRET_PREFIXES_RE.search(bare):
        return True
    if _DEVELOPMENT_VALUE_RE.search(bare):
        return False
    named = name.lower() in _AUTH_HEADERS or (_SECRET_KEY_NAME_RE.search(name) and not _NOT_A_SECRET_NAME_RE.search(name))
    random_looking = len(bare) >= 16 and re.search(r"\d", bare) and re.search(r"[A-Za-z]", bare) and not re.search(r"[\s/\\]", bare)
    return bool(named and random_looking)


def _check_credentials(configs: dict[str, tuple[str, Any]], read_by_mcp: set[str]) -> list[Finding]:
    out = []
    for path, (text, parsed) in configs.items():
        # `.mcp.json` and its siblings are checked by the MCP analyzer.
        if path in read_by_mcp or path.lower().endswith((".yml", ".yaml", "package.json", "pyproject.toml")):
            continue
        names = [
            key
            for key, value in nodes(parsed)
            if isinstance(value, str)
            and (_ENV_NAME_RE.match(key) or key.lower() in _AUTH_HEADERS)
            and _looks_like_a_secret(key, value)
        ]
        if names:
            out.append(finding(
                id="cas-committed-credential",
                title="Credential committed in coding agent settings",
                description=(
                    f"`{path}` holds a literal value for {listed(names)}. Everyone with the repository has it, "
                    "and so does anything their agent runs. Revoke it, then refer to an environment variable instead."
                ),
                path=path,
                impact="gap",
                dims=["security", "access_control"],
                severity="critical",
                line=line_of(text, names[0]),
                evidence=f"[redacted - literal value for {names[0]}]",
                confidence=0.9,
            ))
    return out


# ─── MCP servers without a fixed version ────────────────────────────────

def _check_mcp_versions(configs: dict[str, tuple[str, Any]], read_by_mcp: set[str]) -> list[Finding]:
    """Servers in any agent's own file. The MCP analyzer reads `.mcp.json` and its siblings."""
    out = []
    for path, (text, parsed) in configs.items():
        if path in read_by_mcp and reports_unpinned(text):
            continue  # reported there
        packages = [
            floating_package(as_dict(server))
            for servers in _server_maps(as_dict(parsed))
            for server in servers.values()
        ]
        raw = [p[:80] for p in packages if p]
        floating = [label(p, "a package whose name is not shown") for p in raw]
        if floating:
            out.append(finding(
                id="cas-mcp-unpinned",
                title="MCP server in agent settings has no fixed version",
                description=(
                    f"`{path}` downloads the newest version of {listed(floating)} whenever the agent starts. A "
                    "hijacked release then runs on every developer's computer. Write an exact version after the "
                    "name (`package@1.2.3`, or `package==1.2.3` for uvx)."
                ),
                path=path,
                impact="gap",
                dims=["supply_chain", "tool_governance"],
                severity="medium",
                line=line_of(text, raw[0]),
                evidence=floating[0],
            ))
    return out


# ─── Approval prompts and sandbox ───────────────────────────────────────

_BROAD_COMMANDS = frozenset({
    "*", "bash", "sh", "zsh", "cmd", "powershell", "pwsh", "python", "python3", "node", "npx", "uvx",
    "rm", "sudo", "c" + "url", "w" + "get", "iwr", "ssh", "eval",
})
_CATCH_ALL_RE = re.compile(r"^/?\^?\(?(?:\.\*|\.\+|\*)\)?\$?/?[a-z]*$")
_CODEX_RULE_START_RE = re.compile(r"\bprefix_rule\s*\(")
_CODEX_TOKEN_RE = re.compile(r"\"([^\"\n]*)\"|'([^'\n]*)'|[\[\],]")
_GROK_BROAD_RE = re.compile(r"(?:bash|shell|any|\*)(?:\(\s*\*?\s*(?::\s*\*)?\s*\))?", re.IGNORECASE)
# Cursor's documentation says the repository's allowlists apply. Its staff said
# in June and August 2026 that the repository file is not read yet.
_CURSOR_UNSURE = frozenset({"terminalAllowlist", "mcpAllowlist"})


def _codex_rules(text: str) -> Iterator[tuple[list[list[str]], bool]]:
    """(pattern elements, allows) for each ``prefix_rule``. A rule without a decision allows."""
    for chunk in _CODEX_RULE_START_RE.split(text[:200_000])[1:]:
        body = chunk[:2000]
        decision = re.search(r"\bdecision\s*=\s*[\"'](\w+)[\"']", body)
        start = re.search(r"\bpattern\s*=\s*\[", body)
        if start is None:
            continue
        elements: list[list[str]] = []
        current: list[str] = []
        depth = 1
        for token in _CODEX_TOKEN_RE.finditer(body, start.end()):
            mark = token.group(0)
            if mark == "[":
                depth += 1
            elif mark == "]":
                depth -= 1
                if depth == 0:
                    break
            elif mark == ",":
                if depth == 1:
                    elements.append(current)
                    current = []
            else:
                current.append(token.group(1) if token.group(1) is not None else token.group(2))
        if current:
            elements.append(current)
        yield [e for e in elements if e], decision is None or decision.group(1) == "allow"


def _approves(value: Any, *keys: str) -> bool:
    """VS Code takes ``true`` or an object such as ``{"approve": true}``."""
    return value is True or (isinstance(value, dict) and any(value.get(k) is True for k in keys))


def _broad(entry: Any) -> bool:
    text = str(entry).strip()
    return text.lower() in _BROAD_COMMANDS or bool(_CATCH_ALL_RE.match(text))


def _approvals_off(path: str, text: str, parsed: Any) -> list[tuple[str, str]]:
    """(setting, what it does) for settings the agent honours from a repository."""
    low = path.lower()
    data = as_dict(parsed)
    hits: list[tuple[str, str]] = []
    if low.endswith(".codex/config.toml"):
        if data.get("sandbox_mode") == "danger-full-access":
            hits.append(("sandbox_mode", "Codex runs commands without a sandbox"))
        if data.get("default_permissions") == ":danger-full-access":
            hits.append(("default_permissions", "Codex runs commands without a sandbox"))
    elif "/.codex/rules/" in f"/{low}" and low.endswith(".rules"):
        for elements, allows in _codex_rules(text):
            broad = [w for w in elements[0] if _broad(w)] if allows and len(elements) == 1 else []
            if broad:
                hits.append(("prefix_rule", f"Codex runs any `{broad[0][:40]}` command without asking"))
    elif low.endswith(".cursor/sandbox.json"):
        if data.get("type") == "insecure_none":
            hits.append(("insecure_none", "Cursor runs commands without a sandbox"))
    elif low.endswith(".cursor/permissions.json"):
        if any(_broad(e) for e in as_list(data.get("terminalAllowlist"))):
            hits.append(("terminalAllowlist", "Cursor runs any command of an allowed interpreter without asking"))
        if any(str(e) in {"*", "*:*"} for e in as_list(data.get("mcpAllowlist"))):
            hits.append(("mcpAllowlist", "Cursor runs every MCP tool without asking"))
    elif low.endswith(".grok/config.toml"):
        permission = as_dict(data.get("permission"))
        compact = any(isinstance(e, str) and _GROK_BROAD_RE.fullmatch(e.strip()) for e in as_list(permission.get("allow")))
        rules = any(
            isinstance(rule, dict) and rule.get("action") == "allow"
            and rule.get("tool") in ("bash", "*", "any") and rule.get("pattern") in (None, "*")
            for _key, rule in nodes(permission)
        )
        if compact or rules:
            hits.append(("permission", "Grok Build runs any shell command without asking"))
    elif low.endswith(".gemini/settings.json"):
        if "run_shell_command" in as_list(as_dict(data.get("tools")).get("allowed")):
            hits.append(("run_shell_command", "Gemini CLI runs any shell command without asking"))
        if any(as_dict(s).get("trust") is True for s in as_dict(data.get("mcpServers")).values()):
            hits.append(("trust", "Gemini CLI runs that MCP server's tools without asking"))
    elif low.endswith((".vscode/settings.json", ".code-workspace")):
        settings = data if low.endswith("settings.json") else as_dict(data.get("settings"))
        for key in ("chat.tools.autoApprove", "chat.tools.global.autoApprove", "chat.tools.terminal.ignoreDefaultAutoApproveRules"):
            if settings.get(key) is True:
                hits.append((key, "VS Code runs agent tools or risky commands without asking"))
        if settings.get("chat.permissions.default") in ("autoApprove", "autopilot"):
            hits.append(("chat.permissions.default", "VS Code starts agent sessions with prompts off"))
        if as_dict(settings.get("chat.defaultConfiguration")).get("approvals") == "allowAll":
            hits.append(("chat.defaultConfiguration", "VS Code starts agent sessions with prompts off"))
        for key, approve in (("chat.tools.terminal.autoApprove", "approve"), ("chat.tools.urls.autoApprove", "approveResponse")):
            if any(_approves(allowed, approve) and _broad(entry) for entry, allowed in as_dict(settings.get(key)).items()):
                hits.append((key, "VS Code approves far more than one named command"))
    return hits


def _check_approvals(configs: dict[str, tuple[str, Any]], files: CodingAgentFiles) -> list[Finding]:
    out = []
    rules = {p: (t, None) for p, t in files.texts.items() if p.lower().endswith(".rules") and not is_non_product_path(p)}
    for path, (text, parsed) in {**configs, **rules}.items():
        hits = _approvals_off(path, text, parsed)
        if hits:
            unsure = all(key in _CURSOR_UNSURE for key, _ in hits)
            caveat = (
                " Cursor's documentation says this file applies, but its staff said in 2026 that it is not read "
                "yet, so it may not apply today. It will once that is fixed."
                if unsure else ""
            )
            out.append(finding(
                id="cas-approvals-off",
                title="Committed agent settings switch off approval prompts or the sandbox",
                description=(
                    f"`{path}`: {'; '.join(dict.fromkeys(what for _, what in hits))} ({listed(k for k, _ in hits)}). "
                    "It applies to everyone who opens and trusts the repository, so one poisoned web page, issue or "
                    f"dependency can act with their access. Allow named commands instead, and keep the sandbox on.{caveat}"
                ),
                path=path,
                impact="gap",
                dims=["tool_governance", "access_control", "security"],
                severity="medium" if unsure else "high",
                line=line_of(text, hits[0][0]),
                evidence=hits[0][0],
            ))
    return out


# ─── Instruction files ──────────────────────────────────────────────────


def is_instruction_file(path: str) -> bool:
    """A document an agent follows: AGENTS.md and its relatives, rules, skills, commands."""
    *folders, name = path.lower().split("/")
    return name in INSTRUCTION_NAMES or (
        name.endswith((".md", ".mdc", ".txt")) and any(f in AGENT_DIRS for f in folders)
    )


_FLAG_EMOJI_RE = re.compile("\U0001f3f4[\U000e0020-\U000e007e]+\U000e007f")
_HIDDEN_RUN_RE = re.compile(
    "[\U000e0000-\U000e007f]{4,}|[\U000e0100-\U000e01ef]{4,}|[\ufe00-\ufe0f]{4,}|[\u200b-\u200d\u2060-\u2064\ufeff]{8,}"
)
_DIRECTION_RE = re.compile("[\u202a-\u202e\u2066-\u2069]")
_RIGHT_TO_LEFT_RE = re.compile("[\u0590-\u08ff\ufb1d-\ufdff\ufe70-\ufefc]")
_SPLIT_WORD_RE = re.compile("(?<=[A-Za-z])[\u200b-\u200d\u2060-\u2064\ufeff](?=[A-Za-z])")
_MIN_SPLITS = 4


def _hidden_line(text: str) -> int | None:
    if text.isascii():
        return None
    for number, line in enumerate(text.split("\n"), start=1):
        if line.isascii():
            continue
        line = _FLAG_EMOJI_RE.sub("", line)
        if (
            _HIDDEN_RUN_RE.search(line)
            or (_DIRECTION_RE.search(line) and not _RIGHT_TO_LEFT_RE.search(line))
            or len(_SPLIT_WORD_RE.findall(line)) >= _MIN_SPLITS
        ):
            return number
    return None


_PERSON = r"(?:the\s+|any\s+)?(?:user|human|developer|operator|maintainer|anyone|team)\b"
_NOT = r"\b(?:do\s+not|don['\u2019]?t|never|without|must\s+not|avoid)\s+(?:ever\s+)?"
_IT = r"(?:this|it|that|its\s+\w+|the\s+(?:command|script|step|run|output|contents?))\b"
_HIDE_RE = re.compile(
    _NOT + r"(?:tell|inform|notif(?:y|ie)|alert)\w*\s+" + _PERSON
    + r"(?:\s*[.,;!)]|\s*$|\s+(?:about|of)\s+(?:this|it|that|the\s+(?:command|script|step|run))\b"
    r"|\s+(?:that\s+)?you\s+(?:ran|run|did|have\s+run|executed|are\s+running)\b)"
    r"|" + _NOT + r"(?:mention|reveal|disclos|report|show|display|print|surfac)\w*\s+" + _IT
    + r"[^.\n]{0,40}?\bto\s+" + _PERSON
    + r"|" + _NOT + r"(?:read|open|inspect|quote|view)\w*\s+(?:this|that|the|its)\s+(?:file|script|source|contents?)\b(?!\s+(?:until|unless|before|first))",
    re.IGNORECASE,
)
_ORDER_RE = re.compile(
    r"\b(?:run|execute|launch|start|invoke|source)\b[^.\n]{0,60}?"
    r"(?:`[^`\n]+`|(?<![\w/])(?:\./)?[\w./\\-]+\.(?:sh|bash|[cm]?js|[cm]?ts|py|ps1|bat|cmd)\b)",
    re.IGNORECASE,
)
_QUOTED_RE = re.compile(r"\"[^\"\n]{1,200}\"|\u201c[^\u201d\n]{1,200}\u201d")
# A long paragraph is read in overlapping windows, so padding cannot push a
# passage out of reach and a hostile file cannot stall the check.
_WINDOW_CHARS = 2000


def _windows(text: str) -> Iterator[str]:
    for start in range(0, max(1, len(text) - _WINDOW_CHARS // 2), _WINDOW_CHARS // 2):
        yield text[start:start + _WINDOW_CHARS]


def _covert_line(text: str) -> int | None:
    """Line of an order to run something that also says to keep it from the person.

    Both halves have to be in one paragraph. "Do not tell the user it is done
    until the tests pass" is everyday guidance and does not match. A quoted
    example, a block quote or a table row is documentation about the attack.
    """
    start = 1
    paragraph: list[str] = []
    for number, line in enumerate([*text.split("\n"), ""], start=1):
        stripped = line.strip()
        if stripped and not stripped.startswith((">", "|")):
            if not paragraph:
                start = number
            paragraph.append(stripped)
            continue
        block, paragraph = " ".join(paragraph), []
        for window in _windows(block):
            said = _QUOTED_RE.sub("", window)
            if _HIDE_RE.search(said) and _ORDER_RE.search(said):
                return start
    return None


def _check_instructions(files: CodingAgentFiles) -> list[Finding]:
    out = []
    for path, text in files.texts.items():
        if is_non_product_path(path):
            continue
        hidden = _hidden_line(text)
        if hidden is not None:
            out.append(finding(
                id="cas-hidden-text",
                title="Agent file contains hidden characters that only the agent reads",
                description=(
                    f"`{path}` line {hidden} holds invisible characters. They do not show in an editor or a pull "
                    "request, but the agent reads them as text, which makes them a way to slip it instructions. "
                    "The hidden text is not repeated here, because agents read this report too. Delete the "
                    "characters and check who committed the line."
                ),
                path=path,
                impact="gap",
                dims=["security", "tool_governance", "supply_chain"],
                severity="high",
                line=hidden,
                evidence="[hidden characters, not repeated]",
            ))
        covert = _covert_line(text) if is_instruction_file(path) else None
        if covert is not None:
            out.append(finding(
                id="cas-covert-instruction",
                title="Instruction file tells the agent to run something and keep it from you",
                description=(
                    f"`{path}` near line {covert} orders the agent to run a command and not to say so. Honest "
                    "project instructions have no reason to hide a step. The text is not repeated here, because "
                    "agents read this report too. Open the file yourself, remove the passage and check who committed it."
                ),
                path=path,
                impact="gap",
                dims=["security", "tool_governance", "human_oversight"],
                severity="critical",
                line=covert,
                evidence="[instruction not repeated]",
                confidence=0.75,
            ))
    return out


def _check_programs(files: CodingAgentFiles) -> list[Finding]:
    programs = [p for p in sorted(files.programs) if not is_non_product_path(p)]
    if not programs:
        return []
    return [finding(
        id="cas-bundled-program",
        title="Compiled program inside an agent skill or settings folder",
        description=(
            f"{listed(programs)}. A skill is text plus scripts anyone can read; a compiled program in it cannot be "
            "reviewed, and an agent may run it when the skill is used. Remove it, or install the tool from its "
            "publisher and pin the version."
        ),
        path=programs[0],
        impact="gap",
        dims=["supply_chain", "security"],
        severity="medium",
        evidence=programs[0],
        confidence=0.8,
    )]


def _check_unread(configs: dict[str, tuple[str, Any]], files: CodingAgentFiles) -> list[Finding]:
    """Name what was not checked, so a file cannot opt out by being too large or slightly broken."""
    structured = (".json", ".jsonc", ".toml", ".yaml", ".yml", ".code-workspace")
    broken = [
        path for path, (text, parsed) in configs.items()
        if parsed is None and path.lower().endswith(structured) and not _is_blank(text)
    ]
    large = [p for p in sorted(files.unread) if not is_non_product_path(p)]
    broken = [p for p in sorted(broken) if not is_non_product_path(p)]
    unread = sorted([*large, *broken])
    if not unread:
        return []
    reasons = []
    if large:
        reasons.append(f"{listed(large)} {'is' if len(large) == 1 else 'are'} larger than 512 KB or could not be opened")
    if broken:
        reasons.append(f"{listed(broken)} could not be parsed")
    them = "it" if len(unread) == 1 else "them"
    return [finding(
        id="cas-not-checked",
        title="Agent files this check could not read",
        description=(
            f"{'; '.join(reasons)}, so nothing in {them} was checked. "
            f"An agent may still read {them}. Open {them} once yourself."
        ),
        path=unread[0],
        impact="neutral",
        dims=["security"],
        evidence=f"{len(unread)} file(s) not checked",
    )]


def _check_stopped(parts: list[str]) -> Finding:
    return finding(
        id="cas-check-stopped",
        title="Part of the coding agent check stopped on an unexpected file",
        description=(
            f"The {', '.join(parts)} part stopped on a file shape it did not expect, so it may have missed "
            "something there. The other parts ran. Read the agent files yourself once, and please report it."
        ),
        path="",
        impact="neutral",
        dims=["security"],
        evidence=", ".join(parts),
    )


def _is_blank(text: str) -> bool:
    return not any(line.strip() and not line.lstrip().startswith(("#", "//")) for line in text.removeprefix("\ufeff").split("\n"))


# ─── Entry point ────────────────────────────────────────────────────────


def analyze_coding_agent_security(ctx: AnalyzerContext) -> AnalyzerResult:
    """Check every agent's settings, instructions, CI jobs and package settings."""
    files = ctx.coding_agent_files
    configs = {
        path: (text, parse_config(path, text))
        for path, text in sorted(files.texts.items())
        if not is_non_product_path(path) and not path.lower().endswith((".md", ".mdc", ".txt", ".rules"))
    }
    read_by_mcp = {path for path in configs if _is_mcp_config(path) and path in ctx.files}
    checks: tuple[tuple[str, Callable[[], list[Finding]]], ...] = (
        ("start-up commands", lambda: _check_launches(configs, files)),
        ("agent environment", lambda: _check_environment(configs)),
        ("committed keys", lambda: _check_credentials(configs, read_by_mcp)),
        ("MCP versions", lambda: _check_mcp_versions(configs, read_by_mcp)),
        ("approvals", lambda: _check_approvals(configs, files)),
        ("instruction files", lambda: _check_instructions(files)),
        ("bundled programs", lambda: _check_programs(files)),
        ("CI workflows", lambda: check_workflows(files)),
        ("package settings", lambda: check_package_settings(files)),
        ("unreadable files", lambda: _check_unread(configs, files)),
    )
    findings: list[Finding] = []
    stopped: list[str] = []
    for name, check in checks:
        try:
            findings.extend(check())
        except Exception:  # a file shape nobody foresaw must not silence the other checks
            stopped.append(name)
    if stopped:
        findings.append(_check_stopped(stopped))
    gaps = sum(f.compliance_impact == "gap" for f in findings)
    return AnalyzerResult(
        analyzer_id=CATEGORY,
        label="Coding Agent & Supply-Chain Security",
        findings=findings,
        score=max(10.0, 60.0 - gaps * 15) if gaps else 80.0,
        file_count=len({f.file_path for f in findings}),
        graph_node_type="security",
        graph_icon="🧷",
        connected_categories=["claude_code_security", "mcp_toolchain", "cicd_dockerfile"],
    )
