"""What the structure of the code says about its agents: do they meet, and does the loop end?

Line patterns answer most of this (see ``agent_cascade``). These questions need
more than a line: whether two agents in a graph are two agents, whether one
agent's answer goes to the next, and whether the ``for`` around a model call
counts steps or retries.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator

from scanner.analyzers._base import AnalyzerContext, _cached_ast, is_test_path, product_files
from scanner.analyzers._js_flow import (
    _MAX_SOURCE_CHARS,
    JS_EXTENSIONS,
    _bracket_pairs,
    split_strings,
    strip_comments,
)
from scanner.analyzers._model_access import _PY_MODEL_CALLS, _callee

AGENT_SDK_RE = re.compile(
    r"\b(?:agents|pydantic_ai|langgraph|langchain|crewai|smolagents|agno|autogen\w*|google\.adk|strands|semantic_kernel|llama_index)\b"
)
AGENT_MAKERS = frozenset({
    "Agent", "LlmAgent", "SequentialAgent", "LoopAgent", "ParallelAgent", "CodeAgent", "ToolCallingAgent", "AssistantAgent",
    "ConversableAgent", "ChatCompletionAgent", "FunctionAgent", "ReActAgent", "AgentExecutor", "create_react_agent", "create_agent",
    "create_tool_calling_agent", "create_openai_tools_agent", "create_openai_functions_agent", "initialize_agent",
    "create_deep_agent",
})
RUNS = frozenset({
    "run", "run_sync", "run_async", "run_stream", "run_streamed", "arun", "invoke", "ainvoke", "stream", "astream", "kickoff",
    "kickoff_async", "initiate_chat", "iter",
})
_MAX_LOOKUPS = 400


def python_trees(ctx: AnalyzerContext, words: re.Pattern[str]) -> Iterator[tuple[str, ast.Module]]:
    """The product's Python files that hold one of ``words``, parsed."""
    for path, content in product_files(ctx):
        if path.lower().endswith(".py") and not is_test_path(path) and words.search(content):
            tree = _cached_ast(ctx, path, content)
            if tree is not None:
                yield path, tree


def functions_of(tree: ast.Module) -> list[tuple[str, ast.AST, list[ast.AST]]]:
    """``(name, node, own nodes)`` for the module and each function; a nested function's nodes are its own."""
    out: list[tuple[str, ast.AST, list[ast.AST]]] = []
    pending: list[tuple[str, ast.AST]] = [("", tree)]
    while pending:
        name, owner = pending.pop()
        nodes: list[ast.AST] = []
        inside = list(ast.iter_child_nodes(owner))
        while inside:
            node = inside.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                pending.append((node.name, node))
                nodes += node.decorator_list
                continue
            nodes.append(node)
            inside += ast.iter_child_nodes(node)
        out.append((name, owner, nodes))
    return out


def _last(name: str) -> str:
    return name.rpartition(".")[2]


def agent_names(trees: list[tuple[str, ast.Module]]) -> set[str]:
    """Names bound to an agent anywhere in the project: ``writer = Agent(...)``."""
    names: set[str] = set()
    for _path, tree in trees:
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call) and _last(_callee(node.value.func)) in AGENT_MAKERS:
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        names.add(target.id)
                    elif isinstance(target, ast.Attribute):
                        names.add(target.attr)
    return names


def agents_run(nodes: list[ast.AST], names: set[str]) -> set[str]:
    """Which of ``names`` these nodes run: ``Runner.run(writer, q)`` or ``writer.invoke(q)``."""
    run: set[str] = set()
    for node in nodes:
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in RUNS):
            continue
        first = [*node.args[:1], *(k.value for k in node.keywords if k.arg in ("starting_agent", "agent"))]
        for value in (node.func.value, *first):
            name = value.id if isinstance(value, ast.Name) else value.attr if isinstance(value, ast.Attribute) else ""
            if name in names:
                run.add(name)
    return run


# ─── Whose answer goes where ────────────────────────────────────────────

_MAX_NODES = 600


def bound_in(node: ast.AST) -> Iterator[tuple[ast.expr, ast.expr]]:
    """``(target, value)`` for each name or attribute a statement gives a value to."""
    if isinstance(node, ast.Assign):
        yield from ((target, node.value) for target in node.targets)
    elif isinstance(node, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)) and node.value is not None:
        yield node.target, node.value
    elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
        yield node.target, node.iter
    elif isinstance(node, ast.withitem) and node.optional_vars is not None:
        yield node.optional_vars, node.context_expr
    elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("append", "extend", "insert") and node.args:
        yield node.func.value, node.args[-1]


def walk(node: ast.AST) -> Iterator[ast.AST]:
    """``ast.walk`` with an end: a planted expression can be as long as the file."""
    for count, inner in enumerate(ast.walk(node)):
        if count > _MAX_NODES:
            return
        yield inner


def roots_used(node: ast.AST) -> set[str]:
    """``x`` and ``self.x`` in an expression; ``self`` alone says nothing."""
    out: set[str] = set()
    for inner in walk(node):
        if isinstance(inner, ast.Name) and inner.id not in ("self", "cls"):
            out.add(inner.id)
        elif isinstance(inner, ast.Attribute) and isinstance(inner.value, ast.Name) and inner.value.id in ("self", "cls"):
            out.add(f"self.{inner.attr}")
    return out


def _dotted(node: ast.AST) -> str:
    """``state.draft`` for ``state.draft`` and for ``state["draft"]``."""
    parts: list[str] = []
    for _ in range(6):
        if isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        elif isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str):
            parts.append(node.slice.value)
            node = node.value
        else:
            break
    return ".".join([node.id, *reversed(parts)]) if isinstance(node, ast.Name) else ""


def names_used(node: ast.AST) -> set[str]:
    """The names in an expression with the part that is read: ``state.draft``, not only ``state``."""
    out: set[str] = set()
    pending = [node]
    for _ in range(_MAX_NODES):
        if not pending:
            break
        inner = pending.pop()
        name = _dotted(inner)
        if name:
            out.add(name)
        else:
            pending += ast.iter_child_nodes(inner)
    return out - {"self", "cls"}


class Held:
    """Which names hold whose answer. ``state["draft"]`` holds one without ``state["question"]`` doing so."""

    def __init__(self) -> None:
        self._own: dict[str, set[str]] = {}
        self._inside: dict[str, set[str]] = {}

    def add(self, name: str, whose: set[str]) -> bool:
        before = len(self._own.get(name, ()))
        self._own.setdefault(name, set()).update(whose)
        parts = name.split(".")
        for end in range(1, len(parts)):
            self._inside.setdefault(".".join(parts[:end]), set()).update(whose)
        return len(self._own[name]) > before

    def of(self, names: set[str]) -> set[str]:
        """Whose answer is in any of ``names``: held by it, by what it is a part of, or by a part of it."""
        found: set[str] = set()
        for name in names:
            parts = name.split(".")
            found.update(*(self._own.get(".".join(parts[:end]), ()) for end in range(1, len(parts) + 1)), self._inside.get(name, ()))
        return found

    def __bool__(self) -> bool:
        return bool(self._own)


def holders(nodes: list[ast.AST], sources: dict[int, str]) -> Held:
    """``sources``: the id of a call → whose answer it returns."""
    steps = []
    for node in nodes:
        for target, value in bound_in(node):
            direct = {sources[id(n)] for n in walk(value) if id(n) in sources}
            steps.append((names_used(target), names_used(value), direct))
    held = Held()
    for _ in range(3):
        changed = False
        for names, used, direct in steps:
            whose = direct | held.of(used)
            for name in names if whose else ():
                changed = held.add(name, whose) or changed
        if not changed:
            break
    return held


def handed_on(nodes: list[ast.AST], runs: list[tuple[ast.Call, str]]) -> list[tuple[ast.Call, str, str]]:
    """``(run, giver, receiver)`` for each run of an agent that is given another agent's answer."""
    if len({who for _call, who in runs}) < 2:
        return []
    sources = {id(call): who for call, who in runs}
    held = holders(nodes, sources)
    out = []
    for call, receiver in runs:
        given = [*call.args, *(k.value for k in call.keywords)]
        whose = {sources[id(n)] for g in given for n in walk(g) if id(n) in sources and n is not call}
        whose = (whose | held.of({name for g in given for name in names_used(g)})) - {receiver}
        out += [(call, giver, receiver) for giver in sorted(whose)]
    return out


def _crew_sizes(tree: ast.Module) -> list[int]:
    """How many agents each crew in the file has; 2 when the code does not say."""
    sizes: list[int] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and _last(_callee(node.func)) == "Crew":
            agents = next((k.value for k in node.keywords if k.arg == "agents"), None)
            if isinstance(agents, ast.List) and not any(isinstance(item, ast.Starred) for item in agents.elts):
                sizes.append(len(agents.elts))
            elif not (isinstance(agents, ast.Attribute) and agents.attr == "agents"):  # `self.agents`: counted below
                sizes.append(2)
        elif isinstance(node, ast.ClassDef):
            made = [f for f in node.body if isinstance(f, ast.FunctionDef) and any(_callee(d) == "agent" for d in f.decorator_list)]
            if made:
                sizes.append(len(made))
    return sizes


def python_agents_meet(ctx: AnalyzerContext) -> tuple[bool, bool]:
    """``(one agent's work reaches another, every crew has a single agent)``."""
    trees = list(python_trees(ctx, AGENT_SDK_RE))
    names = agent_names(trees)
    sizes = [size for _path, tree in trees for size in _crew_sizes(tree)]
    if any(size > 1 for size in sizes):
        return True, False
    for _path, tree in trees:
        functions = functions_of(tree)
        runs = {name: agents_run(nodes, names) for name, _owner, nodes in functions if name}
        nodes_of_graph: set[str] = set()
        for _name, owner, nodes in functions:
            here = agents_run(nodes, names)
            if len(here) > 1:  # two agents picked by an `if`, or asked the same question, never meet
                here_run = [(n, who) for n in nodes if isinstance(n, ast.Call) for who in agents_run([n], names)]
                if handed_on(nodes, here_run):
                    return True, False
            for decorator in getattr(owner, "decorator_list", ()):
                tool = _callee(decorator)
                if here and _last(tool) in ("tool", "tool_plain", "function_tool") and tool.partition(".")[0] not in here:
                    return True, False
            for node in nodes:
                if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "add_node" and node.args):
                    continue
                value = node.args[1] if len(node.args) > 1 else node.args[0]
                name = value.id if isinstance(value, ast.Name) else value.attr if isinstance(value, ast.Attribute) else ""
                if name in names:
                    nodes_of_graph.add(name)
                elif runs.get(name):
                    nodes_of_graph |= runs[name]
                elif isinstance(value, ast.Call) and _last(_callee(value.func)) in AGENT_MAKERS:
                    nodes_of_graph.add(f"line {node.lineno}")
        if len(nodes_of_graph) > 1:
            return True, False
    return False, bool(sizes)


# ─── TypeScript and JavaScript ──────────────────────────────────────────

_TS_AGENTS_RE = re.compile(r"@mastra/|@openai/agents")
_NEW_AGENT_RE = re.compile(r"\bnew\s+Agent\s*(\()")
_NETWORK_RE = re.compile(r"\bnew\s+AgentNetwork\s*\(|\b\w{0,60}[aA]gent\w{0,60}\.network\s*\(|\.network\s*\(\s*messages")
_AGENTS_KEY_RE = re.compile(r"[{,]\s*agents\s*:\s*[{(]\s*\w")
_RUN_RE = re.compile(r"\b(?:const|let|var)\s+(\w{1,60})\s*=\s*await\s+run\(\s*(\w{1,60})\b")
_NEXT_RUN_RE = re.compile(r"\brun\(\s*(\w{1,60})\s*,([^;]{0,400})")
_FOR_RE = re.compile(r"\bfor\s*\(\s*(?:let|var)\s+\w{1,40}\s*=\s*\w{1,40}\s*;[^;{}]{1,80};[^;{})]{1,40}\)\s*\{")


def _ts_files(ctx: AnalyzerContext, words: re.Pattern[str]) -> Iterator[tuple[str, str, str]]:
    """``(path, code with strings blanked, code)``."""
    for path, content in product_files(ctx):
        if path.lower().endswith(JS_EXTENSIONS) and len(content) <= _MAX_SOURCE_CHARS and not is_test_path(path) and words.search(content):
            source = strip_comments(content)
            yield path, split_strings(source)[0], source


def ts_agents_meet(ctx: AnalyzerContext) -> bool:
    for _path, code, _source in _ts_files(ctx, _TS_AGENTS_RE):
        if _NETWORK_RE.search(code):
            return True
        pairs = _bracket_pairs(code)
        for number, made in enumerate(_NEW_AGENT_RE.finditer(code)):
            if number > _MAX_LOOKUPS:
                break
            opener = made.start(1)
            if _AGENTS_KEY_RE.search(code, opener, min(pairs.get(opener, opener), opener + 4_000)):
                return True
        for number, first in enumerate(_RUN_RE.finditer(code)):
            if number > 50:
                break
            result = re.compile(rf"\b{re.escape(first.group(1))}\b")
            for later in _NEXT_RUN_RE.finditer(code, first.end(), first.end() + 3_000):
                if later.group(1) != first.group(2) and result.search(later.group(2)):
                    return True
    return False


# ─── A loop that ends ───────────────────────────────────────────────────

_LOOP_WORDS_RE = re.compile(r"\brange\s*\(|\bmax_iter\b")
_COUNTED_WORDS_RE = re.compile(r"\bfor\s*\(")
_TS_ROUND_RE = re.compile(r"\bawait\b[^;]{0,400}\b(?:messages|tools|input|contents)\b")
_TS_GROWS_RE = re.compile(r"\.\s*push\s*\(|\.\s*concat\s*\(|=\s*\[\s*\.\.\.")


def counted_rounds(ctx: AnalyzerContext) -> tuple[str, str] | None:
    """``(file, line)`` of a loop that lets the agent take a fixed number of steps.

    The loop has to call the model and carry something into the next round.
    ``for attempt in range(3)`` around one model call only retries it.
    """
    for path, tree in python_trees(ctx, _LOOP_WORDS_RE):
        crew = False
        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                crew = crew or any("crewai" in name for name in [getattr(node, "module", "") or "", *(a.name for a in node.names)])
        for node in ast.walk(tree):
            if crew and isinstance(node, ast.keyword) and node.arg == "max_iter":
                return path, "max_iter=..."
            if not (isinstance(node, ast.For) and isinstance(node.iter, ast.Call) and _callee(node.iter.func) == "range"):
                continue
            asks = grows = False
            for count, inner in enumerate(ast.walk(node)):
                if count > 3_000:
                    break
                if isinstance(inner, ast.Call):
                    last = _last(_callee(inner.func))
                    asks = asks or (last in _PY_MODEL_CALLS and any(k.arg in ("messages", "input", "contents", "tools") for k in inner.keywords))
                    grows = grows or last in ("append", "extend")
                grows = grows or isinstance(inner, ast.AugAssign)
            if asks and grows:
                rounds = node.iter.args[-1] if node.iter.args else None
                shown = str(rounds.value) if isinstance(rounds, ast.Constant) else rounds.id if isinstance(rounds, ast.Name) else "..."
                return path, f"for ... in range({shown})"[:120]
    for path, code, source in _ts_files(ctx, _COUNTED_WORDS_RE):
        pairs = _bracket_pairs(code)
        for number, loop in enumerate(_FOR_RE.finditer(code)):
            if number > _MAX_LOOKUPS:
                break
            opener = loop.end() - 1
            end = min(pairs.get(opener, opener), opener + 8_000)
            if _TS_ROUND_RE.search(code, opener, end) and _TS_GROWS_RE.search(code, opener, end):
                return path, " ".join(source[loop.start():loop.end()].split())[:120]
    return None


__all__ = [
    "agent_names", "agents_run", "bound_in", "counted_rounds", "functions_of", "handed_on", "holders", "names_used", "roots_used", "python_agents_meet", "python_trees",
    "ts_agents_meet", "walk",
]
