"""A chat finding must point at a chat, not at code that mentions one.

A run of 0.21.0 over real repositories put "Conversational AI surface with no
Art. 50(1) AI-interaction disclosure" at the top of two founder briefs, and
neither repository has a chat:

* a security scanner whose fix advice *shows* an SDK call: ``llm.chat`` stood
  inside a string, next to regular expressions that look for LLM libraries;
* a hook handler that reads transcripts: ``if (data.role === "assistant")``.

The scan of a front end reads its copy on purpose, because a chat is often
visible only as text and a route string. The second half of this file holds the
chat screens and backends that must therefore still be found.
"""

from __future__ import annotations

import time

import pytest

from scanner.analyzers._base import AnalyzerContext
from scanner.analyzers._js_flow import strip_comments
from scanner.analyzers.article_50_transparency import detect_art50_signals


def _chat(files: dict[str, str]):
    return detect_art50_signals(AnalyzerContext(files=files, file_list=sorted(files))).chat


def _found(source: str, path: str = "src/app.ts") -> bool:
    return _chat({path: source}).present


# ─── Not a chat: the two real files, and what each finding would move to ────

FIX_ADVICE = r"""export const LLM01_PATTERNS: InjectionPattern[] = [
  {
    id: 'LLM01',
    title: 'Missing input validation before LLM API call',
    regex: /(?:openai|anthropic|ai|llm|chat|completion|generate)\.\w*(?:create|complete|chat)\s*\(/,
    remediation:
      'Validate and sanitize all user input before passing to LLM APIs:\n' +
      '  const sanitized = validateInput(userInput, { maxLength: 4096, allowedChars: /^[\\w\\s.,!?]+$/ });\n' +
      '  await llm.chat({ messages: [{ role: "user", content: sanitized }] });',
    auto_fixable: true,
  },
];
"""

LIBRARY_DETECTOR = r"""const LLM_IMPORT_PATTERNS = [
  /require\s*\(\s*['"](?:openai|@anthropic-ai\/sdk|anthropic|cohere|langchain)['"]\)/i,
  /(?:OpenAI|Anthropic|ChatCompletion|ChatAnthropic)\s*\(/i,
  /\.chat\.completions\.create\b/i,
];

export function hasLLMImport(fileContent: string): boolean {
  return LLM_IMPORT_PATTERNS.some(p => p.test(fileContent));
}
"""

HOOK_HANDLER = """import { readFileSync } from "fs";

function inferEventType(data: Record<string, unknown>): string {
  if (data.tool) return "PostToolUse";
  if (data.role === "user") return "UserPromptSubmit";
  if (data.role === "assistant") return "PostToolUse";
  return "unknown";
}

console.log(inferEventType(JSON.parse(readFileSync(0, "utf-8"))));
"""

STALE_API_NAMES = r"""const SIGNATURES: Record<string, { stale: RegExp; current: string }> = {
  "openai-chat": { stale: /openai\.ChatCompletion\.create|chat\.completions\.create/, current: "client.responses.create" },
  "anthropic": { stale: /anthropic\.completions/, current: "client.messages.create" },
};
"""

USAGE_TIPS = """export function tips(queries: Query[], risk: string) {
  return {
    description: `${queries.length} queries in this session. Each follow-up re-reads the full conversation. Edit your prompt.`,
    impact: `Save ~${queries.length * 300} tokens from reduced conversation overhead.`,
    advice: "High risk: conversation may discuss billing. Use `npx @anthropic-ai/claude-code` instead.",
  };
}
"""


@pytest.mark.parametrize(
    "source",
    [FIX_ADVICE, LIBRARY_DETECTOR, HOOK_HANDLER, STALE_API_NAMES, USAGE_TIPS],
    ids=["fix-advice", "library-detector", "hook-handler", "api-names", "usage-tips"],
)
def test_code_that_only_mentions_a_chat_is_not_one(source: str) -> None:
    assert not _found(source)


def test_the_finding_does_not_move_to_a_worse_match_in_another_file() -> None:
    assert not _chat({
        "src/cli.ts": HOOK_HANDLER,
        "src/chub.ts": STALE_API_NAMES,
        "src/graph.ts": USAGE_TIPS,
        "src/scanner.ts": FIX_ADVICE,
        "src/utils.ts": LIBRARY_DETECTOR,
    }).present


@pytest.mark.parametrize(
    "source",
    [
        'export const isReply = (e: Entry) => "assistant" === e.type;\n',
        'export const isOther = (e: Entry) => e.type !== "assistant";\n',
        'export function cost(e: Entry) {\n  switch (e.type) {\n    case "assistant":\n      return e.tokens;\n  }\n}\n',
    ],
)
def test_comparing_a_role_value_is_not_a_chat(source: str) -> None:
    assert not _found(source)


@pytest.mark.parametrize(
    "example",
    [
        "'const reply = await client.messages.create({ role: \"assistant\", content: text });'",
        "'messages.push({ role: \"assistant\", content: reply })'",
        "`import { assistant } from \"@acme/sdk\"`",
        "'const assistant = createAgent(options);'",
    ],
)
def test_a_string_that_is_itself_code_is_an_example(example: str) -> None:
    assert not _found(f"export const RULE = {{ id: 'R1', remediation: {example} }};\n")
    # Also on a page that shows it: documentation of an API is not the chat.
    assert not _found(f"export const Page = () => <pre>{{{example}}}</pre>;\n", "src/Docs.tsx")


def test_an_example_that_spans_lines_is_an_example_too() -> None:
    example = '`\nconst reply = await client.messages.create({\n  messages: [{ role: "assistant", content: text }],\n});\n`'
    assert not _found(f"export const SNIPPET = {example};\n")


def test_a_note_about_talking_to_someone_is_not_an_ai_chat() -> None:
    seed = 'await db.note.create({ body: "Followed up on LinkedIn conversation. Client needs a quote by Friday." });\n'
    assert not _found(seed, "prisma/seed/index.ts")


# ─── Still a chat: screens ──────────────────────────────────────────────────

MESSAGE_LIST = """export function MessageList({ messages }: Props) {
  return (
    <ul>
      {messages.map((m) => (
        <li key={m.id} className={m.role === "assistant" ? "bubble-left" : "bubble-right"}>{m.content}</li>
      ))}
    </ul>
  );
}
"""

CHAT_PANEL = """export function Panel() {
  const [messages, setMessages] = useState<Message[]>([]);
  const send = async (text: string) => {
    const res = await api.send(text);
    setMessages((prev) => [...prev, { role: "assistant", content: res.reply }]);
  };
  return <Composer onSend={send} messages={messages} />;
}
"""

ROLE_ATTRIBUTE = """export const Reply = ({ text }: { text: string }) => <Bubble role="assistant">{text}</Bubble>;
"""

DOM_CHAT = """const log = document.querySelector("#log");
export function show(message) {
  const row = document.createElement("div");
  row.className = message.role === "assistant" ? "left" : "right";
  row.textContent = message.content;
  log.append(row);
}
"""


@pytest.mark.parametrize(
    ("path", "source"),
    [
        ("src/MessageList.tsx", MESSAGE_LIST),
        ("src/Panel.tsx", CHAT_PANEL),
        ("src/Reply.jsx", ROLE_ATTRIBUTE),
        ("public/chat.js", DOM_CHAT),
    ],
)
def test_a_screen_that_shows_assistant_messages_is_a_chat(path: str, source: str) -> None:
    assert _found(source, path)


@pytest.mark.parametrize(
    "jsx",
    [
        '<Input placeholder="Ask the assistant anything" />',
        "<h2>Start a new conversation</h2>",
        "<p>This is the beginning of your conversation with Max.</p>",
        "<p>I'm your travel assistant. What can't you find?</p>",
        # A closing or self-closing tag earlier on the line is not a regular expression.
        '<div><b>Help</b><Input placeholder="Ask the assistant anything" /></div>',
        "<div><Icon {...props} /><p>Ask the assistant anything</p></div>",
    ],
)
def test_a_screen_is_still_found_from_its_copy(jsx: str) -> None:
    assert _found(f"export const Screen = (props) => {jsx};\n", "src/Screen.tsx")


def test_a_template_that_draws_a_screen_is_read_as_copy() -> None:
    source = "root.innerHTML = `\n  <section>\n    <h1>Ask the assistant</h1>\n    <input name=\"q\">\n  </section>\n`;\n"
    assert _found(source, "public/widget.js")


@pytest.mark.parametrize(
    "literal",
    [
        '"You are a helpful assistant."',
        '"You are Max, a sales rep. Keep the conversation short and friendly."',
        '"Start a conversation with our AI to plan your next trip."',
        '"New conversation"',
        "`Hello ${format(user.name)}, I am your assistant for today.`",
        '"Relax and let the assistant do the work; return to it any time."',
        # A prompt or a hint that mentions a call is not an example of code.
        '"You are a helpful assistant. Use search({ query }) and never call process.exit()."',
        '"Act as a travel assistant and answer with book({ city })."',
    ],
)
def test_prompts_and_interface_text_outside_a_component_still_count(literal: str) -> None:
    assert _found(f"export const TEXT = {literal};\n", "src/text.ts")


# ─── Still a chat: calls and routes ─────────────────────────────────────────


@pytest.mark.parametrize(
    "source",
    [
        'const res = await fetch("/api/assistant/messages", { method: "POST", body });\n',
        "const res = await fetch(`${BASE_URL}/v1/conversation/${id}/reply`, { method: \"POST\", body });\n",
        'if (url.pathname === "/api/assistant" && request.method === "POST") return reply(request);\n',
    ],
)
def test_a_request_to_a_chat_route_is_a_chat(source: str) -> None:
    assert _found(source)


@pytest.mark.parametrize(
    "source",
    [
        "const r = await openai.chat.completions.create({ model, messages });\n",
        "const r = await anthropic.messages.create({ model, max_tokens: 500, messages });\n",
        "const r = await new OpenAI().responses.create({ model, input });\n",
        "const text = await llm.invoke(question);\n",
        "send(`Reply: ${(await llm.invoke(question)).content}`);\n",
        "send(`<p>${ok ? `${await llm.chat({ messages })}` : \"none\"}</p>`);\n",
    ],
)
def test_a_direct_model_call_is_a_chat(source: str) -> None:
    signal = _chat({"src/reply.ts": source})
    assert signal.present


def test_a_call_between_two_apostrophes_is_still_a_call() -> None:
    jsx = "export const Hint = () => <p>Don't wait. {use(llm.invoke(question))} It won't take long.</p>;\n"
    assert _found(jsx, "src/Hint.tsx")


@pytest.mark.parametrize(
    "source",
    [
        'import { ConversationChain } from "langchain/chains";\n',
        'const { ConversationChain } = require("langchain/chains");\n',
        'const chains = await import("langchain/chains");\n',
        'import "llamaindex/register";\n',
    ],
)
def test_loading_a_chat_library_is_a_chat(source: str) -> None:
    assert _found(source)


@pytest.mark.parametrize(
    "client",
    [
        'import { streamText } from "ai";\n',
        'import OpenAI from "openai";\n',
        'import { createAnthropic } from "@ai-sdk/anthropic";\n',
        'const MODEL_URL = "https://api.openai.com/v1/chat/completions";\n',
    ],
)
def test_a_role_comparison_counts_in_a_file_that_talks_to_a_model(client: str) -> None:
    turns = 'export const turns = (messages) => messages.filter((m) => m.role === "assistant").length;\n'
    assert _found(client + turns, "app/api/reply/route.ts")


def test_the_evidence_is_the_real_chat_when_a_mention_comes_first() -> None:
    signal = _chat({
        "a/cli.ts": HOOK_HANDLER,
        "b/scanner.ts": FIX_ADVICE,
        "c/reply.ts": FIX_ADVICE + "const r = await anthropic.messages.create({ model, messages });\n",
    })
    assert (signal.file_path, signal.snippet) == ("c/reply.ts", "anthropic.messages.create")


# ─── The lexer behind it ────────────────────────────────────────────────────


def test_a_tag_that_closes_is_not_a_regular_expression() -> None:
    line = '<div><b>x</b><Icon {...p} /><Input placeholder="Ask / answer" /></div>'
    assert strip_comments(line) == line
    assert strip_comments("a.split(/>/)") == "a.split(/ /)"


def test_where_a_regular_expression_ends() -> None:
    assert strip_comments(r"x = /[/]'\/`/g + 'a'; // note") == "x = /" + " " * 7 + "/g + 'a';" + " " * 8
    assert strip_comments("x = /[a\n// note\ny = 1") == "x = /[a\n       \ny = 1"  # a division after all


def test_hostile_files_are_read_in_bounded_time() -> None:
    word = '"assistant" === x;\n'
    started = time.perf_counter()
    for body in (
        "`${" * 60_000,
        "'\"" * 90_000,
        "'" + "\\'" * 90_000,
        "`" * 180_001,
        "/[" * 20_000,
        "/[/]" * 10_000,
        "=/[/][/]" * 5_000,
        "{" * 180_000,
        '"assistant" === ' * 11_000,
        "`" + '"assistant" === ' * 11_000 + "`",
        '"' + "a.b(" * 45_000 + ' assistant"',
        '"' + "a" * 90_000 + " 'one two three four conversation'" * 6_000 + '"',
    ):
        _found(word + body)
    assert time.perf_counter() - started < 20
