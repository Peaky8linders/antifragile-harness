"""Small products the way people write them, collected by an independent review.

``agent_cases.txt`` holds the code: ``#### name`` starts a product, ``=== path``
a file. Here is what the path finder has to say about each. The two worst
answers are "no agent" where one runs, and a value the code does not support.
"""

from __future__ import annotations

import importlib
import random
import re
import time
from pathlib import Path

import pytest

from scanner.analyzers._agentic_evidence import agent_paths
from scanner.analyzers._base import AnalyzerContext


def _read_cases() -> dict[str, dict[str, str]]:
    cases: dict[str, dict[str, str]] = {}
    text = (Path(__file__).parent / "agent_cases.txt").read_text(encoding="utf-8")
    for block in re.split(r"(?m)^#### ", text)[1:]:
        name, _, rest = block.partition("\n")
        parts = re.split(r"(?m)^=== ", rest)[1:]
        cases[name.strip()] = {p.partition("\n")[0].strip(): p.partition("\n")[2] for p in parts}
    return cases


CASES = _read_cases()


def _context(files: dict[str, str]) -> AnalyzerContext:
    return AnalyzerContext(files=files, file_list=sorted(files))


# ─── An agent runs, and this is where and how ───────────────────────────────

# name → (entry, metrics that must have this value; the others are open questions)
ONE_PATH: dict[str, tuple[str, dict[str, str]]] = {
    # hand-written loops
    "anthropic class loop with dispatch by if/elif": ("POST /chat", {"LC": "D"}),
    "anthropic streaming loop": ("POST /api/chat", {"LC": "D", "CP": "S"}),
    "litellm loop": ("respond()", {}),
    "gemini manual": ("ask()", {}),
    "openai responses with parsed args": ("answer()", {}),
    "openai tool runner / assistants": ("run()", {}),
    "bedrock converse": ("lambda_handler()", {"LC": "D"}),
    "anthropic computer use": ("loop()", {}),
    "mcp client loop": ("main()", {}),
    "PY match dispatch": ("go()", {}),
    "litellm function in repo pattern with class & abstract provider": ("POST /chat", {"LC": "D", "CP": "S"}),
    "github issue triage action": ("triage.py", {"LC": "I"}),
    # the model's words run as they are
    "hand-written ReAct text parser": ("agent()", {}),
    "json action loop": ("step()", {}),
    "llm generated code exec": ("analyse()", {}),
    "eval of model output": ("doit()", {}),
    # loops of an SDK
    "anthropic tool runner beta": ("go()", {}),
    "gemini automatic function calling": ("ask()", {}),
    "google genai chats automatic": ("go()", {}),
    "anthropic toolRunner TS": ("go()", {}),
    "openai runTools TS": ("go()", {}),
    "gemini TS": ("go()", {}),
    "js commonjs openai functions v3": ("run()", {}),
    # frameworks
    "strands call": ("lambda_handler()", {"LC": "D"}),
    "dspy react": ("ask()", {}),
    "browser use": ("go()", {"LC": "I"}),
    "openai agents fastapi sessions": ("POST /messages", {"LC": "D", "CP": "C"}),
    "langgraph custom graph with node functions": ("POST /chat/{thread_id}", {"LC": "D", "CP": "S"}),
    "langgraph handwritten tool node": ("ask()", {}),
    "crewai yaml crewbase": ("run()", {"LC": "I", "CP": "C", "AP": "C"}),
    "django class based view": ("post()", {"LC": "D"}),
    "flask get_json": ("POST /chat", {"LC": "D"}),
    "telegram bot": ("on_text()", {"LC": "D"}),
    "slack bolt mention": ("mention()", {"LC": "D"}),
    "celery email worker": ("handle_mail()", {}),
    "pydantic ai deps + web handlers": ("POST /support", {"LC": "D"}),
    "google adk runner": ("POST /run", {"LC": "D"}),
    "claude agent sdk client": ("main()", {"ES": "W"}),
    "autogen 0.4": ("go()", {"AP": "C"}),
    "llamaindex workflow": ("main()", {"AP": "C"}),
    "smolagents code agent": ("q()", {}),
    "langgraph mcp adapters (official README)": ("main()", {}),
    "create_react_agent tools from function": ("ask()", {}),
    "create_react_agent toolkit": ("ask()", {}),
    "create_react_agent toolkit var": ("ask()", {}),
    "create_agent langchain 1.x positional var": ("ask()", {}),
    "initialize_agent": ("ask()", {}),
    "create_sql_agent": ("ask()", {}),
    "create_pandas agent": ("ask()", {}),
    "autogen 0.2 classic": ("go()", {}),
    "openai swarm": ("go()", {"AP": "C"}),
    "semantic kernel": ("go()", {}),
    "llamaindex from_tools": ("go()", {}),
    "agent executor from_agent_and_tools": ("go()", {}),
    "openai agents tools appended": ("go()", {"AP": "C"}),
    "pydantic ai register tool after": ("POST /ask", {"LC": "D"}),
    "agno knowledge + team": ("go()", {"AP": "C"}),
    "haystack agent": ("go()", {}),
    "subclassed Agent": ("go()", {}),
    "claude sdk with allowed tools in options kw only": ("go()", {}),
    # ways in
    "fastapi websocket + class service in other file": ("WEBSOCKET /ws/{cid}", {"LC": "D", "CP": "C"}),
    "streamlit chat with memory list": ("app.py", {"LC": "D", "CP": "S"}),
    "chainlit": ("main()", {"LC": "D"}),
    "discord bot class": ("on_message()", {"LC": "D"}),
    "twilio whatsapp flask form": ("POST /whatsapp", {"LC": "D"}),
    "cli typer": ("ask()", {}),
    "tornado/aiohttp/starlette handler": ("POST /chat", {"LC": "D"}),
    "api add_api_route": ("POST /chat", {"LC": "D"}),
    "flask get_json direct": ("POST /chat", {"LC": "D"}),
    "session store dep": ("POST /chat", {"LC": "D"}),
    # TypeScript
    "next chat route ai sdk v5": ("POST /api/chat", {"LC": "D", "CP": "S"}),
    "express hand loop anthropic class": ("POST /chat", {"LC": "D"}),
    "openai chat completions loop TS": ("ask()", {}),
    "openai loop with map lookup": ("ask()", {}),
    "mastra": ("POST /api/chat", {"LC": "D", "CP": "C"}),
    "nest controller service": ("POST /chat", {"LC": "D"}),
    "hono worker": ("POST /api/ask", {"LC": "D"}),
    "cloudflare agents sdk": ("onChatMessage()", {"LC": "D", "CP": "S"}),
    "langgraph ts": ("POST /run", {"LC": "D", "CP": "S"}),
    "openai agents sdk ts": ("src/bot.ts", {"LC": "D", "AP": "C"}),
    "ai sdk ToolLoopAgent": ("POST /api/chat", {"LC": "D", "CP": "S"}),
    "claude agent sdk ts": ("review()", {"LC": "I"}),
    "ts spread config": ("POST /api/chat", {"LC": "D", "CP": "S"}),
    "ts call with variable options": ("POST /api/chat", {"LC": "D", "CP": "S"}),
    "ts anthropic loop with params object": ("go()", {}),
    "ts pipeline helper: dispatch in other function": ("POST()", {"LC": "D", "CP": "S"}),
    "TS regex and division confusions": ("POST()", {"LC": "D"}),
    "JSX text with quotes": ("act()", {}),
    "TS arrow class property + this": ("src/a.ts", {}),
    "TS trpc + next pages api": ("/api/chat", {"LC": "D", "CP": "S"}),
    "TS export const POST = arrow": ("POST /api/chat", {"LC": "D", "CP": "S"}),
    "TS export const POST = withAuth(async ...)": ("POST /api/chat", {"LC": "D", "CP": "S"}),
    "TS createTRPC protected": ("src/router.ts", {"LC": "D"}),
    "TS express Router controller import": ("POST /chat", {"LC": "D"}),
    # values that must stay open, and one that approval does not change
    "coding agent runs tests with run_command tool": ("fix()", {"RH": "P"}),
    "LC index search tool": ("nightly()", {}),
    "RH send on answer": ("POST /ask", {"LC": "D"}),
    "RH commit unrelated": ("POST /ask", {"LC": "D"}),
    "AP title generator then agent": ("chat()", {}),
    "CP table messages is an audit log": ("POST /ask", {"LC": "D"}),
    "CP config file read + written": ("ask()", {}),
    "CP token cache": ("ask()", {}),
    "CP open name collision across functions": ("ask()", {}),
    "LC provided id only": ("POST /reports/{report_id}/summarise", {}),
    "LC admin cron with secret header": ("GET /cron/nightly", {}),
    "LC fetch internal config": ("nightly()", {}),
    "LC redis client.get": ("nightly()", {}),
    "sqlalchemy get only": ("nightly()", {}),
    "context only": ("POST /brief", {}),
    "thread id only": ("POST /brief/{thread}", {}),
    "TS mail reader is not chat history": ("triage()", {"LC": "I"}),
    "TS agent.create real": ("POST /ask", {"LC": "D", "AP": "C"}),
    "TS drizzle conversation audit": ("POST /api/chat", {"LC": "D"}),
    "TS web_search word in a tool comment/desc": ("GET /api/chat", {}),
    "TS fetch to own api with tool": ("nightly()", {}),
    "TS needsApproval on one tool of two": ("POST /api/chat", {"LC": "D", "CP": "S"}),
    "PY needs_approval on one tool of two": ("POST /ask", {"LC": "D"}),
    "router then approval": ("POST /ask", {"LC": "D"}),
    "PY raise in dispatcher unrelated check": ("POST /ask", {}),
    "PY no check version": ("POST /ask", {"LC": "D"}),
    "ES comment": ("main()", {"ES": "W"}),
    "ES remote MCP http": ("main()", {}),
    "ES TS mcp unpinned with ai sdk": ("go()", {"ES": "W"}),
    "ES version pinned latest tag": ("go()", {"ES": "W"}),
    "python settled hides": ("support()", {}),
    # agents by their import, whatever they are called here
    "import as module alias": ("POST /a", {"LC": "D"}),
    "agent class aliased": ("go()", {}),
    "crewai aliased crew": ("go()", {"AP": "C"}),
    "create_react_agent aliased": ("go()", {}),
    "project reexports agent lib": ("go()", {}),
    "star import": ("go()", {}),
    "own package called agents defines agents with sdk": ("POST /a", {"LC": "D"}),
    "own agents package plus openai agents sdk (src layout)": ("POST /a", {"LC": "D"}),
    "own agents module that defines Agent class wrapping": ("POST /a", {"LC": "D"}),
    "conditional import": ("go()", {}),
    "import inside function": ("go()", {}),
    "ts alias import": ("go()", {}),
    "ts namespace import": ("POST()", {"LC": "D", "CP": "S"}),
    "ts openai agents namespace": ("go()", {}),
    "ts reexport of lib": ("go()", {}),
    "ts Runner class": ("POST()", {"LC": "D"}),
    "ts bun/commonjs require": ("POST /x", {"LC": "D"}),
    "ts langchain createAgent": ("POST()", {"LC": "D"}),
    "ts monorepo workspace package": ("POST /api/a", {"LC": "D"}),
    "ts agents subclass cloudflare Agent": ("ask()", {}),
    # agents that are handed to the route
    "dependency annotated": ("POST /chat", {"LC": "D"}),
    "typed Depends agent": ("POST /chat", {"LC": "D"}),
    "Annotated Depends agent": ("POST /chat", {"LC": "D"}),
    "request.app.state": ("POST /chat", {"LC": "D"}),
    "dataclass container": ("POST /chat", {"LC": "D"}),
    "lru_cache singleton factory": ("POST /chat", {"LC": "D"}),
    "abstract base with subclass": ("POST /chat", {"LC": "D"}),
    "class property agent": ("ask()", {}),
    "nest provider token injection": ("POST /chat/ask", {"LC": "D"}),
    "nest class field anthropic loop two files": ("onChat()", {"LC": "D"}),
    "ts fastify + tsyringe": ("POST /ask", {"LC": "D"}),
    # split over files, or next to files that only mention agents
    "langgraph minimal split": ("POST /chat", {"LC": "D"}),
    "create_react split": ("POST /chat", {"LC": "D"}),
    "ts loop function named Agent": ("supportAgent()", {}),
    "file with only shared tools and types": ("go()", {}),
    "claude agent sdk hooks file": ("go()", {}),
    "ts chatbot page that renders tool parts": ("POST /api/chat", {"LC": "D", "CP": "S"}),
    "ts tools from function with arg": ("POST /api/chat", {"LC": "D", "CP": "S"}),
    "ts vercel ai-chatbot template": ("POST /api/chat", {"LC": "D", "CP": "C"}),
    "language detection lookup": ("greet()", {}),
    # one agent's work reaches another: the other's tools and servers count
    "ts AP real chain": ("go()", {"AP": "C"}),
    "planner to executor: dangerous second agent": ("POST /task", {"LC": "D", "CP": "C", "AP": "C", "ES": "W"}),
    "handoff: specialist has the tools": ("POST /task", {"LC": "D", "AP": "C", "ES": "W"}),
    "handoff via handoff() helper": ("POST /task", {"LC": "D", "AP": "C"}),
    # values that must stay open
    "ts CP: getThread for email": ("answer()", {"LC": "I"}),
    "CP chat prompt + chat log": ("POST /chat", {"LC": "D"}),
    "CP user preferences table": ("POST /chat", {"LC": "D"}),
    "CP message outbox table": ("POST /chat", {"LC": "D"}),
    "LC presigned url": ("nightly()", {}),
    "LC dict get url": ("nightly()", {}),
    "LC pagination": ("nightly()", {}),
    "LC TS getBaseUrl": ("digest()", {}),
    "RH ok word that is about something else": ("POST /chat", {"LC": "D"}),
    "LC D: param is id only typed str in Path": ("POST /orders/summary", {}),
    "LC D: loop on own list": ("POST /refresh", {}),
    # the route next door has a method of the same name, and no agent
    "only one named: str.translate": ("translate()", {}),
    # a third set, written after both reviews
    "langgraph supervisor": ("POST /run", {"LC": "D", "AP": "C"}),
    "claude agent sdk streaming in fastapi with mcp file": ("POST /ask", {"LC": "D"}),
    "ai sdk generateText with stopWhen in a cron route": ("GET /api/cron", {}),
    "langchain chain with bound tools and manual execution": ("POST /q", {"LC": "D"}),
    "ollama tools": ("ask()", {}),
    "text to sql": ("answer()", {}),
    "ts text to sql": ("answer()", {}),
    "discord js bot with agent": ("bot.js", {"LC": "D"}),
    "openai agents realtime / voice in websocket": ("WEBSOCKET /ws", {}),
    "vercel tool with MCP client http": ("POST /api/chat", {"LC": "D", "CP": "S"}),
    "django ninja + pydantic ai": ("POST /ask", {"LC": "D"}),
    "two unrelated services in one monorepo": ("nightly()", {}),
    "agent persisted by postgres checkpointer context manager": ("POST /chat", {"LC": "D", "CP": "C"}),
    "nextjs server action": ("ask()", {"LC": "D"}),
    "anthropic web search hosted tool only": ("news()", {"LC": "I"}),
    "ts hosted web search": ("news()", {"LC": "I"}),
    "only one named: form.validate": ("validate()", {}),
    "only one named: executor.submit": ("submit()", {}),
    "settled file hides loop": ("supportAgent()", {}),
}


@pytest.mark.parametrize("name", ONE_PATH)
def test_the_way_in_and_only_what_the_code_shows(name: str) -> None:
    entry, expected = ONE_PATH[name]
    applies, paths = agent_paths(_context(CASES[name]))
    assert applies.applies, applies.reason
    assert [p.entry for p in paths] == [entry]
    assert applies.not_followed == []  # it was followed
    shown = {metric: evidence.value for metric, evidence in paths[0].metrics.items() if evidence.value != "X"}
    assert shown == expected, {m: e.note for m, e in paths[0].metrics.items()}


# ─── Several agents ─────────────────────────────────────────────────────────


# name → (metrics every path has, the tools of each path)
SEVERAL: dict[str, tuple[dict[str, str], list[list[str]]]] = {
    "AP two agents picked by if (alternatives, never both)": ({}, [["quote"], ["refund"]]),
    "AP two agents parallel on same question": ({}, [["quote"], ["refund"]]),
    "AP TS alternatives": ({}, [["quote"], ["refund"]]),
    "ts AP sequential agents where second not given output": ({}, [["x"], ["y"]]),
    "AP: result list": ({}, [["x"], ["y"]]),
    "state dict": ({}, [["x"], ["y"]]),
    "agent in dict registry": ({"LC": "D"}, [["quote"], ["refund"]]),
    "three agents behind one route + triage": ({"LC": "D"}, [["quote"], ["refund"]]),
    "two agents one route, both dropped params": ({"LC": "D"}, [["refund"], ["run_shell"]]),
    "ifexp picks agent": ({"LC": "D"}, [["refund"], ["run_shell"]]),
    "reassigned agent var": ({"LC": "D"}, [["refund"], ["run_shell"]]),
    "ts two agents one route": ({"LC": "D"}, [["lookup"], ["shell", "webSearch"]]),
}


@pytest.mark.parametrize("name", SEVERAL)
def test_agents_that_never_meet_are_paths_of_their_own(name: str) -> None:
    expected, tools = SEVERAL[name]
    applies, paths = agent_paths(_context(CASES[name]))
    assert sorted(p.tools for p in paths) == tools and applies.not_followed == []
    assert len({p.entry for p in paths}) == 1
    for path in paths:
        assert path.metrics["AP"].value == "X", path.metrics["AP"].note
        assert {metric: path.metrics[metric].value for metric in expected} == expected


@pytest.mark.parametrize(
    ("name", "tools"),
    [
        ("planner to executor: dangerous second agent", ["run_shell", "search_docs"]),
        ("handoff: specialist has the tools", ["refund_order"]),
        ("handoff via handoff() helper", ["lookup", "refund_order"]),
        ("ts AP real chain", ["x", "y"]),
        ("TS agent.create real", ["lookupUser", "refund"]),
        ("ts tools from function with arg", ["readPage", "refund"]),
        ("agno knowledge + team", []),
    ],
)
def test_the_tools_of_the_next_agent_are_named(name: str, tools: list[str]) -> None:
    (path,) = agent_paths(_context(CASES[name]))[1]
    assert path.tools == tools


def test_the_evidence_of_one_agent_is_not_given_to_another() -> None:
    _applies, paths = agent_paths(_context(CASES["one route, two agents; the worse one is second"]))
    seen = {p.tools[0]: (p.entry, p.metrics["LC"].value, p.metrics["CP"].value) for p in paths}
    assert seen == {"lookup": ("POST /ask", "D", "X"), "run_shell": ("POST /ask", "D", "C")}


def test_an_agent_in_the_other_language_is_not_lost() -> None:
    _applies, paths = agent_paths(_context(CASES["two agents, one unfollowed: silently lost"]))
    assert sorted((p.entry, p.metrics["LC"].value) for p in paths) == [("POST /public/support", "D"), ("nightly()", "X")]


# ─── Named, but not followed ────────────────────────────────────────────────

NOT_FOLLOWED = {
    "langgraph with command goto model": "a.py",
    "instructor intent router": "a.py",
    "generateObject router": "index.ts",
    "llm proxy that only forwards": "a.py",
    "structured output through a tool (auto choice)": "a.py",
    "PY TabError/py2 syntax file with agent": "a.py",
    "go agent": "main.go",
    "vue / svelte / go": "main.go",
}


@pytest.mark.parametrize("name", NOT_FOLLOWED)
def test_what_cannot_be_followed_is_named(name: str) -> None:
    applies, _paths = agent_paths(_context(CASES[name]))
    assert applies.applies and [place.path for place in applies.not_followed] == [NOT_FOLLOWED[name]]
    assert "could not be followed" in applies.reason


def test_what_cannot_be_followed_is_named_next_to_other_paths() -> None:
    files = {**CASES["generateObject router"], **CASES["cli typer"]}
    applies, paths = agent_paths(_context(files))
    assert [p.entry for p in paths] == ["ask()"]
    assert [place.path for place in applies.not_followed] == ["index.ts"]


def test_the_tools_file_of_a_followed_agent_is_not_reported() -> None:
    applies, _paths = agent_paths(_context(CASES["openai agents fastapi sessions"]))
    assert applies.not_followed == []


# ─── No agent ───────────────────────────────────────────────────────────────

NO_AGENT = [
    "real estate agents", "airline crew", "airline crew with django", "event dispatcher", "RPA/insurance with tools kw", "ts express non-ai agent",
    "ts run + non ai", "claude code hooks/ cli", "a scanner/linter that names tool_calls", "structured output forced via variable",
    "openai agents structured only", "langchain chain only", "TS agent in template string (docs)", "TS agent in docs md component",
    "PY agent in docstring", "notebook agent", "reading the parts of an answer", "reading a stream", "a log of what agents did", "swift fields",
    "ts stream reader", "own agents.py with ORM Agent", "plain chatbot streaming (no tools)", "RAG pipeline", "sentiment classifier with if",
    "json extraction then store by field", "ffmpeg on tts output", "embeddings and eval()", "torch model.eval with hf", "llm observability consumer",
    "pydantic ai extraction only", "langgraph pipeline without model decision", "tests of llm: evaluation harness", "ts plain chatbot useChat page",
    "ts wrapper around streamText with options param", "ts eval harness switch", "instructor extraction",
    "whisper + translate product, no agent", "an answer saved to the database",
]


@pytest.mark.parametrize("name", NO_AGENT)
def test_ordinary_code_is_no_agent(name: str) -> None:
    applies, paths = agent_paths(_context(CASES[name]))
    assert not applies.applies and paths == [], (applies.reason, [p.entry for p in paths])


def test_every_case_has_an_answer() -> None:
    others = {"one route, two agents; the worse one is second", "two agents, one unfollowed: silently lost"}
    assert set(CASES) == set(ONE_PATH) | set(NOT_FOLLOWED) | set(NO_AGENT) | set(SEVERAL) | others


# ─── Small files that used to stall the reader ──────────────────────────────

AGENTS = "from agents import Agent, Runner\nfrom fastapi import FastAPI\napp = FastAPI()\n"
STALLS = {
    "factories that call factories": {
        "a.py": AGENTS + "def f0():\n    return Agent(name='x', tools=[t])\n"
        + "".join(f"def f{i}():\n" + f"    if x: return f{i - 1}()\n" * 40 for i in range(1, 6))
        + "def go(q):\n    return Runner.run_sync(f5(), q)\n"
    },
    "many agents behind many routes": {
        "a.py": AGENTS + "".join(f"a{i} = Agent(name='x', tools=[t])\n" for i in range(300))
        + "def core(q):\n" + "".join(f"    Runner.run_sync(a{i}, q)\n" for i in range(300))
        + "".join(f"@app.post('/r{j}')\ndef r{j}(q: str):\n    return core(q)\n" for j in range(200))
    },
    "one method name in many classes": {
        f"svc{i}/a.py": AGENTS + "class A:\n    def run(self, q):\n        return Runner.run_sync(self.a, q)\n    def __init__(self):\n        self.a = Agent(name='x', tools=[t])\n"
        + "".join(f"    def m{k}(self, q):\n        return self.run(q)\n" for k in range(30))
        for i in range(400)
    },
    "values made of values": {
        "a.py": AGENTS + "a = Agent(name='x', tools=[t])\ndef core(q):\n"
        + "".join(f"    v{i} = [{','.join(f'v{(i * 3 + j) % 200}' for j in range(150))}]\n" for i in range(200)) + "    return Runner.run_sync(a, v1)\n"
        + "".join(f"@app.post('/r{j}')\ndef r{j}(q: str):\n    return core(q)\n" for j in range(200))
    },
    "thousands of small functions": {
        "a.py": "from agents import Agent, Runner\na = Agent(name='x', tools=[t])\n" + "".join(f"def r{j}(q):\n    return Runner.run_sync(a, q)\n" for j in range(5_000))
    },
    "many agents and one that hands over": {
        "a.py": AGENTS + "".join(f"a{i} = Agent(name='x', tools=[t])\n" for i in range(1_500)) + "a0.handoffs = [a1]\ndef go(q):\n    return Runner.run_sync(a0, q)\n"
    },
    "a long comment in an import": {"a.ts": "import { generateText } from 'ai';\nexport const go = (q) => generateText({ model, prompt: q, tools: { a } });\nimport /*" + "x" * 4_000 + "*/\n"},
    "a long gap in an import": {"a.ts": "import { generateText } from 'ai';\nexport const go = (q) => generateText({ model, prompt: q, tools: { a } });\nimport" + " " * 4_000 + ";\n"},
    "typescript, many calls behind many routes": {
        "a.ts": "import { generateText } from 'ai';\nexport async function core(q) {\n" + "  await generateText({ model, prompt: q, tools: { a } });\n" * 60 + "}\n"
        + "".join(f"app.post('/r{j}', async (req, res) => {{ await core(req.body.q); }});\n" for j in range(200))
    },
    "typescript, values made of values": {
        "a.ts": "import { generateText } from 'ai';\nexport async function core(q) {\n"
        + "".join(f"  const v{i} = " + " + ".join(f"v{(i * 3 + j) % 380}" for j in range(130)) + ";\n" for i in range(380))
        + "  await generateText({ model, prompt: q + v3, tools: { a } });\n}\n"
        + "".join(f"app.post('/r{j}', async (req, res) => {{ await core(req.body.q); }});\n" for j in range(60))
    },
}


@pytest.mark.parametrize("name", STALLS)
def test_a_small_file_cannot_stall_the_reader(name: str) -> None:
    start = time.perf_counter()
    applies, paths = agent_paths(_context(STALLS[name]))
    assert applies.applies and paths
    assert time.perf_counter() - start < 25


def test_damaged_code_never_raises() -> None:
    random.seed(11)
    names = sorted(CASES)
    for _ in range(400):
        files = dict(CASES[random.choice(names)])
        for name, text in files.items():
            lines = text.split("\n")
            for _ in range(random.randint(1, 5)):
                at = random.randrange(len(lines))
                lines[at] = random.choice([lines[at][: len(lines[at]) // 2], "", "}", "{ (", "`", "    pass", random.choice(lines), "x = x" + ".y" * 300, "/* "])
            files[name] = "\n".join(lines)
        agent_paths(_context(files))


READERS = [
    "_agent_code", "_agent_metrics_py", "_agent_metrics_ts", "_agent_path_model", "_agent_paths_py", "_agent_paths_ts", "_agent_project_py",
    "_agent_project_ts", "_agent_text_py", "_agent_text_ts", "_agentic_evidence",
]
FILLERS = [" ", "\n", "x", "x.", "(", "{", "[", "a, ", "@a(b) ", "x = ", "'", "get", "_", "new Agent"]


@pytest.mark.parametrize("module", READERS)
def test_no_pattern_can_be_made_to_run_for_long(module: str) -> None:
    """Every pattern of the readers, on the words it looks for followed by thousands of the same characters."""
    patterns = {name: value for name, value in vars(importlib.import_module(f"scanner.analyzers.{module}")).items() if isinstance(value, re.Pattern)}
    for name, pattern in patterns.items():
        heads = {"", *re.findall(r"[A-Za-z_]{3,}", pattern.pattern)[:40]}
        for filler in FILLERS:
            for head in sorted(heads):
                text = (head + filler * 6_000)[:12_000]
                start = time.perf_counter()
                pattern.search(text)
                pattern.fullmatch(text)
                assert time.perf_counter() - start < 1.5, (name, head, filler)
