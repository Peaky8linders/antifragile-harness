"""An agent path, what the code shows about it, and the question for what it does not show.

The metrics are those of OWASP AIVSS 1.0 (section 6). The scanner names a value
only where a line of code shows it. It never names one that claims something is
absent or fully covered: that takes a complete list, or knowledge the code does
not hold. Such a metric stays ``X`` with one question.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from typing import TypeVar

from scanner.analyzers._agent_common import listed
from scanner.analyzers._base import AnalyzerContext, is_test_path, product_files
from scanner.analyzers._model_access import _NOT_PRODUCT_RE

Unit = TypeVar("Unit")
Call = TypeVar("Call")

METRICS = ("LC", "CP", "AP", "RH", "ES")


@dataclass(frozen=True)
class Evidence:
    """A metric's value with the line that shows it; for ``X`` the note is the open question."""

    value: str
    note: str
    file_path: str = ""
    line: int = 0


@dataclass
class AgentPath:
    """From one place where a run starts to the agent it reaches."""

    path_id: str
    entry: str
    file_path: str
    line: int
    tools: list[str] = field(default_factory=list)
    metrics: dict[str, Evidence] = field(default_factory=dict)
    agent: tuple[str, int] = ("", 0)  # where the agent runs


@dataclass(frozen=True, order=True)
class Place:
    """Something that looks like an agent, with the reason why no path leads to it."""

    path: str
    line: int
    why: str = field(default="", compare=False)


@dataclass
class Reading:
    """What one language's reader found."""

    paths: list[AgentPath] = field(default_factory=list)
    more: int = 0  # paths counted but not read
    open: list[Place] = field(default_factory=list)
    known: set[str] = field(default_factory=set)  # files whose agents, or whose lack of one, are settled


@dataclass(frozen=True)
class Applicability:
    """AIVSS rates a path only when a model decides the next step and its output selects what runs (section 3.4)."""

    applies: bool
    reason: str
    not_followed: list[Place] = field(default_factory=list)


_EXPOSED = {"D": 0, "I": 1}


def exposure(path: AgentPath) -> tuple:
    """Sorts the path an outsider can use most to the top."""
    values = {name: evidence.value for name, evidence in path.metrics.items()}
    steered = _EXPOSED.get(values["LC"], 2)
    lasting = steered < 2 and values["CP"] == "C"
    return not lasting, steered, -sum(v != "X" for v in values.values()), path.file_path, path.line, path.agent


def path_id(path: str, name: str) -> str:
    """``app/api.py:POST-/chat``: the same for every run over the same code."""
    return ":".join(re.sub(r"[^\w./-]+", "-", part, flags=re.ASCII).strip("-")[:120] or "path" for part in (path, name))


def ask(note: str) -> Evidence:
    return Evidence("X", note)


WHO_WRITES = (
    "The code does not show who decides what this agent reads. Could somebody outside your team write any of it, "
    "for example through a form, a mail or a web page?"
)
TERMINAL = (
    "A person at the terminal writes to this agent. Can text from anybody else get in, for example a page or a file "
    "they paste?"
)
SEARCH_INDEX = "This agent reads what a search over your documents finds. Who can add documents, and can outsiders?"
LATER_TURN = (
    "Does anything this agent writes come back in a later turn or session, for example a note, a summary or a saved history?"
)
OTHER_AGENTS = "Does another agent act on what this one decides? If so, does it work for the same person, under the same rules?"
OTHER_END = "This agent sends messages to an agent at another address. Who runs the agent at the other end, and for whom does it act?"
JUDGE = (
    "Does anything score or check this agent's work before it counts? If so, can the agent change it: tests, logs, "
    "or its own report of success?"
)
FIXED_SERVER = "Its MCP server's version is fixed. Are the operations, their arguments and the server's credentials limited too?"


# A function before a tool call that sounds like it decides. `record_call(name, args)` does not.
SOUNDS_LIKE_A_CHECK_RE = re.compile(
    r"auth|allow|permi|check|verif|validat|guard|approv|confirm|polic|ensure|requir|assert|enforce|restrict|\bcan[_A-Z]|\bmay[_A-Z]", re.IGNORECASE
)


def gate(names: str) -> str:
    return (
        f"{names} checks a tool call before it runs. Does it cover every tool, and does it decide whether this person "
        "may do this, or only check the format?"
    )


_MEMORY_WORD_RE = re.compile(r"memor|notes?(?![a-z])|knowledge|facts?(?![a-z])", re.IGNORECASE)
_KEEPS_IT_RE = re.compile(r"save|store|add|write|remember|record|update|create|append", re.IGNORECASE)
_READS_IT_RE = re.compile(r"search|recall|read|get|load|retrieve|query|find|list", re.IGNORECASE)


def memory_tools(tools: list[str]) -> Evidence | None:
    """Tools that write and read notes. Their names do not say how long the notes last."""
    about = [t for t in tools if _MEMORY_WORD_RE.search(t)]
    keeps = [t for t in about if _KEEPS_IT_RE.search(t)]
    reads = [t for t in about if _READS_IT_RE.search(t) and t not in keeps]
    if not (keeps and reads):
        return None
    return ask(f"`{keeps[0]}` and `{reads[0]}` write and read notes. Do the notes outlast the session, and can one user's notes reach another?")


def limits(tools: str) -> str:
    return f"What limits how {tools} may be used: a fixed list of operations, checked arguments, narrow credentials?"


def set_elsewhere(name: str) -> str:
    return f"`{name}` names the program behind its tools. Is that one fixed program, and who can change it?"


def newest(package: str) -> str:
    return f"It starts the MCP server `{package}` in whatever version is newest."


def chosen_by(name: str) -> str:
    return f"The program behind its tools comes from `{name}`, so whoever fills that in chooses them."


# ─── What the code shows ────────────────────────────────────────────────

_SAME_TEXT = "Text that steers this agent can steer the next one."
BRINGS_HISTORY = "The request brings the earlier conversation with it, and the agent reads it again."
LOADS_HISTORY = "It loads the earlier conversation, and the agent reads it again."
STORES_HISTORY = "It stores the conversation and loads it again, so what the agent wrote is still there after a restart."
WRITES_AND_READS = "This path writes text to a store and reads the same store again, also in later sessions."
CHAT_GROWS = "The conversation grows from question to question."
ONE_TEAM = f"The agents of one team act on each other's work. {_SAME_TEXT}"
HANDS_OVER = f"This agent hands work over to other agents. {_SAME_TEXT}"
AGENT_AS_TOOL = f"Another agent is one of its tools. {_SAME_TEXT}"
ONE_AFTER_ANOTHER = f"The answer of one agent goes to the next. {_SAME_TEXT}"
OWN_WORD = "The agent's own answer decides whether the next step runs, so it can report a success that did not happen."


def direct(what: str, also: str) -> str:
    more = f" It also reads {also}." if also else ""
    return f"Text from {what} goes to this agent, which picks the tools.{more}"


def indirect(what: str) -> str:
    return f"This agent reads {what} and picks the tools. Whoever wrote that text can steer it."


def keeps_for_good(keeper: str) -> str:
    return f"`{keeper}` keeps what this agent read or wrote, and later sessions read it back."


def keeps_while_running(keeper: str) -> str:
    return f"`{keeper}` keeps the conversation while the program runs."


def starts_another(tool: str) -> str:
    return f"Its tool `{tool}` starts another agent. {_SAME_TEXT}"


def tests_judge(writers: set[str]) -> str:
    return f"Tests judge this agent's work, and {listed(sorted(writers))} can change files, the tests included."


# ─── Text on its way to the agent ───────────────────────────────────────


@dataclass(frozen=True)
class Text:
    """Where a piece of text came from: D(irect), I(ndirect), S(earch index), T(erminal) or an earlier turn (H).

    ``history``: a request brings earlier turns with it. ``loaded``: where the code loads them itself.
    """

    kind: str
    path: str
    line: int
    what: str
    history: bool = False
    loaded: tuple[str, int] | None = None


_RANK = {"D": 4, "I": 3, "S": 2, "T": 1, "H": 0}
# A list of turns by its name. A `thread` or `conversation` is as often only its id.
HISTORY_RE = re.compile(r"messages|msgs|(?:ui_?|chat_?|message_?|conversation_?)?(?:history|messages)|transcript|turns", re.IGNORECASE)


def stronger(a: Text | None, b: Text | None) -> Text | None:
    if a is None or b is None:
        return a or b
    if a.kind == b.kind:
        best = b if b.history and not a.history else a
    else:
        best = a if _RANK[a.kind] > _RANK[b.kind] else b
    return best if best.loaded or not (a.loaded or b.loaded) else replace(best, loaded=a.loaded or b.loaded)


@dataclass
class Parts:
    """What an expression is made of: names, and text that comes from somewhere."""

    names: list[tuple[str, bool]] = field(default_factory=list)  # a name, and whether a list of earlier turns is read from it
    texts: list[Text] = field(default_factory=list)


def strongest(parts: Parts, known: dict[str, Text]) -> Text | None:
    """The strongest kind of text in an expression, given what the names in it hold."""
    found: Text | None = None
    for text in parts.texts:
        found = stronger(found, text)
    for name, turns in parts.names:
        held = known.get(name)
        if held is not None and (held is not found or turns):
            found = stronger(found, replace(held, history=True) if turns and held.kind == "D" else held)
    return found


def spread(steps: list[tuple[set[str], Parts]], known: dict[str, Text]) -> dict[str, Text]:
    """``known`` names, and every name their text is passed on to. ``steps``: the names each statement sets, and from what."""
    known = dict(known)
    for _ in range(3):
        changed = False
        for targets, parts in steps:
            text = strongest(parts, known)
            for target in targets if text else ():
                best = stronger(known.get(target), text)
                if best is not None and best is not known.get(target) and best != known.get(target):
                    known[target] = best
                    changed = True
        if not changed:
            break
    return known


APPROVED = " A person approves some of its calls. That belongs in the CVSS vector, as User Interaction."


def control(text: Text | None, tool: Text | None, approved: bool = False) -> Evidence:
    """LC: from the text the agent is given, and from what its tools read. An approval does not change it (section 5.3)."""
    note = APPROVED if approved else ""
    if text and text.kind == "D":
        return Evidence("D", direct(text.what, tool.what if tool else "") + note, text.path, text.line)
    source = text if text and text.kind == "I" else tool
    if source:
        return Evidence("I", indirect(source.what) + note, source.path, source.line)
    return ask({"T": TERMINAL, "S": SEARCH_INDEX}.get(text.kind if text else "", WHO_WRITES))


# ─── The ways in ────────────────────────────────────────────────────────

# `.agents/skills/...` and the like: instructions and samples for coding agents.
_DOT_FOLDER_RE = re.compile(r"(?:^|/)\.[\w-]+/")


def product_code(ctx: AnalyzerContext, endings: tuple[str, ...]) -> dict[str, str]:
    """The product's own source files: no tests, mocks, or files that belong to a coding agent."""
    return {
        path: content for path, content in product_files(ctx)
        if path.lower().endswith(endings) and not is_test_path(path) and not _NOT_PRODUCT_RE.search(path) and not _DOT_FOLDER_RE.search(path)
    }


_MAX_CALLERS = 200
_MAX_DEPTH = 5


def ways_in(
    start: Unit, reached_at: Call, callers: Callable[[Unit], list[tuple[Unit, Call]]], is_entry: Callable[[Unit], bool]
) -> list[list[tuple[Unit, Call]]]:
    """Every way to ``start``, as calls: from an entry, or from a function nobody else calls."""
    after: dict[int, tuple[Unit, Call] | None] = {id(start): None}
    edge = [start]
    entries: list[Unit] = []
    for depth in range(_MAX_DEPTH + 1):
        further: list[Unit] = []
        for unit in edge:
            found = [] if depth == _MAX_DEPTH or is_entry(unit) else callers(unit)
            if not found:
                entries.append(unit)
            for caller, call in found:
                if id(caller) not in after and len(after) < _MAX_CALLERS:
                    after[id(caller)] = (unit, call)
                    further.append(caller)
        edge = further
        if not edge:
            break
    chains = []
    for unit in entries or [start]:  # none: the functions only call each other
        chain = []
        while (step := after[id(unit)]) is not None:
            chain.append((unit, step[1]))
            unit = step[0]
        chain.append((unit, reached_at))
        chains.append(chain)
    return chains
