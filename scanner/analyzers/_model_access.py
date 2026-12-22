"""Which code talks to a language model, and is it a conversation?

Two decisions rest on this. A product that calls a model is an AI system
(Art. 3(1)), whichever provider it uses, and a product people converse with owes
them the Art. 50(1) notice. Both used to go by the names OpenAI, Anthropic and
LangChain, so a chat built on Gemini, on Vercel's AI SDK, or on a plain HTTP
request was reported as outside the Act.

**Talking to a model** is one of these. A wrong "the Act does not apply" is the
costlier mistake, so this side is generous:

* a model library is imported, or declared as a runtime dependency;
* a request goes to a model's address. The address may stand in the call, in a
  constant, in another file, or in the base address of an HTTP client. A path
  that ends in ``/chat/completions`` says what the request is on any host. An
  allow-list, a price table or a detector's rule names the same address and
  requests nothing;
* the AWS SDK is asked for Bedrock's runtime.

**A conversation** ends up as a "fix before shipping" item, so this side is
strict. An evaluation script and a sketch grader send one prompt the code wrote,
and nobody converses with them. What counts is a chat session or a chat widget
made for models, a model call with a history the code did not write itself, or
the product's own ``/chat`` route, provided the code behind that route reaches a
model: ``/api/chat`` is also what a team messenger calls its messages.
"""

from __future__ import annotations

import ast
import json
import re
from bisect import bisect_left
from collections.abc import Iterator
from dataclasses import dataclass, field

from scanner.analyzers._base import (
    AnalyzerContext,
    _cached_ast,
    is_test_path,
    product_files,
    search_code_files,
)
from scanner.analyzers._js_flow import (
    _MAX_SOURCE_CHARS,
    JS_EXTENSIONS,
    split_strings,
    strip_comments,
)


@dataclass(frozen=True)
class ModelUse:
    """One place in the code, with the text that shows it."""

    path: str
    line: int
    evidence: str


@dataclass
class ModelAccess:
    """``uses`` reach a model; ``chats`` are conversations with one."""

    uses: list[ModelUse] = field(default_factory=list)
    chats: list[ModelUse] = field(default_factory=list)


# ─── What is a model, and where does it live ────────────────────────────

# Dotted module prefixes: a module is a model library when it is one of these or
# lies under one.
_PY_LIBRARIES = (
    "agno", "anthropic", "azure.ai.inference", "chainlit", "claude_agent_sdk", "cohere", "crewai", "dspy", "fireworks",
    "google.adk", "google.genai", "google.generativeai", "groq", "haystack", "instructor", "langchain", "langgraph",
    "litellm", "llama_index", "mistralai", "ollama", "openai", "pydantic_ai", "replicate", "semantic_kernel",
    "smolagents", "strands", "together", "vertexai", "xai_sdk",
)
_PY_LIBRARY_FAMILIES = ("langchain_",)  # langchain_google_genai, langchain_aws, ...
# Modules whose name says too little: these imported names decide.
_PY_BY_NAME = {
    "agents": frozenset({"Agent", "Runner", "function_tool", "handoff", "RunConfig"}),
    "huggingface_hub": frozenset({"InferenceClient", "AsyncInferenceClient"}),
}
# Ordinary words a project also uses for its own folders.
_PY_ORDINARY_WORDS = frozenset({"agents", "fireworks", "haystack", "instructor", "replicate", "strands", "together"})
_JS_LIBRARY_RE = re.compile(
    r"(?:ai|openai|ollama|cohere-ai|groq-sdk|together-ai|langchain|llamaindex|genkit|replicate"
    r"|@anthropic-ai/(?:sdk|bedrock-sdk|vertex-sdk|claude-agent-sdk)|@azure/openai|@azure-rest/ai-inference"
    r"|@google/(?:genai|generative-ai|adk)|@google-cloud/vertexai|@aws-sdk/client-bedrock-(?:agent-)?runtime"
    r"|@huggingface/(?:inference|transformers)|@xenova/transformers|@mlc-ai/web-llm|@vapi-ai/[\w.-]{1,40}"
    r"|@elevenlabs/(?:client|react|elevenlabs-js)|@openai/agents(?:-[\w-]{1,30})?"
    r"|@(?:ai-sdk|copilotkit|genkit-ai|langchain|llamaindex|mastra|mistralai|openrouter)/[\w.-]{1,60})"
    r"(?:/[\w./-]{1,80})?"
)
_JS_CHAT_LIBRARY_RE = re.compile(r"(?:ai|@ai-sdk/[\w.-]{1,60})(?:/[\w./-]{1,80})?")
# Deno and Supabase functions: `npm:openai@6`, `https://esm.sh/@google/genai@1?target=deno`.
_JS_SPECIFIER_RE = re.compile(r"^(?:npm:|jsr:|https://(?:esm\.sh|cdn\.skypack\.dev|cdn\.jsdelivr\.net/npm|unpkg\.com)/)?(.*?)(?:\?.*)?$")
_JS_VERSION_RE = re.compile(r"(?<=[\w-])@[\w.^~*-]{1,40}(?=/|$)")
_OTHER_LANGUAGES = (".go", ".rb", ".java", ".kt", ".swift", ".cs", ".rs", ".scala")
_OTHER_LIBRARY = (
    r"google\.golang\.org/genai|openai/openai-go|sashabaranov/go-openai|anthropics/anthropic-sdk-go|tmc/langchaingo"
    r"|org\.springframework\.ai|dev\.langchain4j|com\.openai\.|com\.anthropic\.|com\.google\.firebase\.ai|com\.google\.genai"
    r"|import\s+(?:FirebaseAI|FoundationModels|OpenAI)\b|using\s+(?:OpenAI|Microsoft\.Extensions\.AI|Azure\.AI)"
    r"|require\s+['\"](?:ruby_llm|openai|anthropic)['\"]|use\s+(?:async_openai|ollama_rs)"
)

_MODEL_HOST = (
    r"(?:https?|wss?)://(?:"
    r"(?:[\w-]{1,20}\.)?api\.openai\.com|api\.(?:anthropic|groq|deepseek|perplexity|fireworks|cerebras)\.(?:com|ai)"
    r"|api\.mistral\.ai|api\.x\.ai|api\.cohere\.(?:ai|com)|api\.together\.(?:ai|xyz)|openrouter\.ai/api"
    r"|generativelanguage\.googleapis\.com|[\w-]{0,60}aiplatform\.googleapis\.com|models\.(?:github|inference\.ai\.azure)\.(?:ai|com)"
    r"|bedrock-(?:agent-)?runtime\.[\w-]{1,40}\.amazonaws\.com|[\w{}$-]{1,80}\.(?:openai|services\.ai)\.azure\.com"
    r"|(?:router|api-inference)\.huggingface\.co|(?:[\w.-]{1,80}\.)?ai[.-]gateway\.[\w.-]{1,80}|gateway\.ai\.cloudflare\.com)(?=[/:?#]|$)"
)
# The path or the port says it whatever the host.
_MODEL_ADDRESS_RE = re.compile(
    _MODEL_HOST + r"|[^\s]{0,300}(?:/|^)(?:chat/completions|openai/deployments/)|[^\s]{0,120}:11434(?=/|$)", re.IGNORECASE
)
_CHAT_PATH_RE = re.compile(r"(?:/|^)(?:chat/completions|v1/messages|v1/responses|api/chat|v\d/chat)(?=[/?#:]|$)")
_RESPONSES_PATH_RE = re.compile(r"/v1/responses(?=[/?#]|$)")
# The product's own chat route: `/chat`, `/api/v1/chat/stream`, `${BASE}/api/chat`. Another host is not ours.
_OWN_CHAT_ROUTE_RE = re.compile(
    r"(?:\$\{\}|https?://(?:localhost|127\.0\.0\.1)(?::\d{1,5})?)?/?(?:[\w-]{1,40}/){0,4}chat(?:bot)?"
    r"(?:/(?:stream|messages?|send|ask))?/?(?:\?[^\s]{0,200})?"
)
_CHAT_ROUTE_FILE_RE = re.compile(
    r"(?:^|/)api/(?:[\w().\[\]-]{1,60}/){0,4}chat(?:bot)?(?:/route|/\+server|/index|\.post)?\.[cm]?[jt]sx?$", re.IGNORECASE
)
# Words for a list of messages that the code was handed or keeps.
_HISTORY_WORD_RE = re.compile(r"messages|msgs|history|conversation|thread|transcript|turns|dialog", re.IGNORECASE)
_NOT_PRODUCT_RE = re.compile(r"(?:^|/)(?:mocks?|__mocks__|e2e|cypress|\.?storybook)/|\.(?:stories|mock)\.[cm]?[jt]sx?$", re.IGNORECASE)
# Too common to connect a request in one file with an address in another.
_EVERYDAY_NAMES = frozenset({"url", "uri", "href", "link", "endpoint", "path", "target", "address", "base", "host", "site", "page", "value"})

# A file without one of these words cannot hold any of the above. Substrings, not one
# pattern: sixty alternatives without case took 14 of the 25 seconds of a large project.
_WORTH_READING = (
    "openai", "anthropic", "claude_agent", "cohere", "mistral", "groq", "gemini", "genai", "generative", "google.adk", "google/adk",
    "vertexai", "ollama", "litellm", "langchain", "langgraph", "llama_index", "llamaindex", "bedrock", "huggingface", "xenova", "together",
    "fireworks", "openrouter", "perplexity", "deepseek", "cerebras", "x.ai", "xai_sdk", "ai-sdk", "mastra", "chainlit", "crewai", "agno",
    "smolagents", "strands", "haystack", "dspy", "instructor", "replicate", "pydantic_ai", "semantic_kernel", "ai-inference", "ai.inference",
    "aiplatform", "ai-gateway", "ai.gateway", "gateway.ai", "11434", "genkit", "copilotkit", "web-llm", "vapi", "elevenlabs", "@cf/", "chat",
    "completions",
)
_WORTH_READING_RE = re.compile(r"\bagents\b|['\":/]ai(?:[/@]|['\"])")


def _worth_reading(content: str) -> bool:
    low = content.lower()
    return any(word in low for word in _WORTH_READING) or bool(_WORTH_READING_RE.search(low))


@dataclass
class _Request:
    """A request to a name that this file does not explain."""

    names: frozenset[str]
    use: ModelUse
    history: bool | None


class _Finds:
    """What the files read so far show. Some answers need all of them."""

    def __init__(self) -> None:
        self.access = ModelAccess()
        self.served: list[ModelUse] = []  # chat routes the product handles
        self.called: list[ModelUse] = []  # chat routes the product calls
        self.addresses: dict[str, str] = {}  # constant name -> model address
        self.open: list[_Request] = []
        self.imports: dict[str, set[str]] = {}

    def request(self, text: str, use: ModelUse, history: bool | None) -> bool:
        """A request is sent to ``text``. True when that is a model."""
        if not _MODEL_ADDRESS_RE.match(text):
            return False
        self.access.uses.append(use)
        if history and _CHAT_PATH_RE.search(text):
            self.access.chats.append(use)
        return True

    def finish(self) -> ModelAccess:
        for request in self.open:
            for name in sorted(request.names - _EVERYDAY_NAMES):
                address = self.addresses.get(name)
                if address and self.request(address, ModelUse(request.use.path, request.use.line, address), request.history):
                    break
        uses = self.access.uses
        if uses:
            reaching = {use.path for use in uses}
            stems = {_stem(path) for path in reaching}
            handled = [route for route in self.served if route.path in reaching or self.imports.get(route.path, set()) & stems]
            if handled or not self.served:
                self.access.chats += [*handled, *self.called]
        return self.access


def _stem(path: str) -> str:
    """`llm` for `lib/llm.ts` and for `lib/llm/index.ts`."""
    parts = [part.split(".")[0] for part in path.replace("\\", "/").split("/")]
    return parts[-2] if len(parts) > 1 and parts[-1] in ("index", "__init__") else parts[-1]


# ─── JavaScript and TypeScript ──────────────────────────────────────────

_LOADED_BEFORE_RE = re.compile(r"(?:\bfrom|\bimport|\brequire\s*\(|\bimport\s*\()\s*$")
_TYPE_ONLY_RE = re.compile(r"\b(?:import|export)\s+type\b[^;]*$")
_TYPE_ARGS = r"(?:<[^<>(){};]{0,80}>\s*)?"
_CALL_RE = re.compile(
    r"(?:(?<![\w$.])((?:[\w$]{1,60}\??\.){0,4}[\w$]{1,60})|(?<=[)\]])\s{0,40}\??\.\s{0,40}([\w$]{1,60}))\s{0,40}" + _TYPE_ARGS + r"\("
)
_REQUESTER_RE = re.compile(r"fetch|request|axios|^got$|^ky$|EventSource|WebSocket|useSWR|stream|sse|post", re.IGNORECASE)
_HTTP_RECEIVER_RE = re.compile(r"axios|http|client|session|api|\bky\b|\bgot\b|request|fetch|\bs\b", re.IGNORECASE)
_SERVER_RE = re.compile(r"^(?:app|router|server|routes?|hono|fastify|blueprint|bp)$", re.IGNORECASE)
_SENDS_RE = re.compile(r"post|put|stream|sse|EventSource|WebSocket|mutation", re.IGNORECASE)
_METHOD_OPTION_RE = re.compile(r"\bmethod\s*:\s*['\"`](?:POST|PUT)", re.IGNORECASE)
_URL_KEY_RE = re.compile(r"\b(?:url|uri|endpoint)\s*:\s*$")
_BASE_KEY_RE = re.compile(r"\b(?:baseURL|baseUrl|base_url|prefixUrl|apiBase)\s*:\s*$")
_CONSTRUCTED_RE = re.compile(r"(?:\bnew\s+[\w$.]{1,80}|\.\s*(?:create|extend|instance))\s*\(\s*\{[^{}]{0,400}$")
_ASSIGNED_RE = re.compile(r"([A-Za-z_$][\w$]{0,60})\s*(?::\s*[\w<>| ]{1,60})?=(?![=>])\s*[^;=\n{\[]{0,200}$")
_KEY_RE = re.compile(r"([A-Za-z_$][\w$]{0,60})\s*:\s*$")
_TABLE_RE = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]{0,60})\s*(?::[^=;\n]{1,80})?=\s*\{[^;]{0,400}$")
_IDENT_RE = re.compile(r"(?<![\w$])[A-Za-z_$][\w$]{0,60}")
_WORKERS_AI_RE = re.compile(r"\bAI\??\s*\.\s*run\s*\(")

_JS_SESSION_RE = re.compile(
    r"(?<![\w$])(?:convertToModelMessages|convertToCoreMessages|createUIMessageStream\w{0,12})\s*\("
    r"|\.\s*(?:startChat|chats\s*\.\s*create)\s*\(|<(?:CopilotPopup|CopilotSidebar|CopilotChat)\b"
)
_JS_CHAT_HOOK_RE = re.compile(r"(?<![\w$.])(?:useChat|useAssistant)\s*" + _TYPE_ARGS + r"\(")
_JS_MODEL_CALL_RE = re.compile(
    r"(?<![\w$])(?:(?:streamText|generateText|streamObject|generateObject)|new\s+Converse(?:Stream)?Command)\s*\("
    r"|\.\s*(?:generateContent(?:Stream)?|(?:messages|responses)\s*\.\s*(?:stream|create|parse)"
    r"|chat\s*(?:\.\s*(?:completions\s*\.\s*)?(?:complete|stream|send|create|parse)\s*)?)\("
    r"|\bAI\??\s*\.\s*run\s*\("
)

# Reading the object a call is given: its brackets, its history field, its body.
_FIELD_TOKEN_RE = re.compile(
    r"[()\[\]{}]|(?<![\w$.])(messages|contents|input|chatHistory|chat_history|history|body|data)\s*(?=[:,}])"
)
_HISTORY_FIELDS = frozenset({"messages", "contents", "input", "chatHistory", "chat_history", "history"})
_ONE_TEXT_FIELDS = frozenset({"contents", "input"})  # usually one text: only a named history counts
_ARGUMENT_TOKEN_RE = re.compile(r"[()\[\]{},]")
_SPREAD_RE = re.compile(r"[()\[\]{}]|\.\.\.")
_MAX_CALL_CHARS = 60_000  # blanked prompts included
_MAX_MODEL_CALLS = 40
_VALUE_CHARS = 400


class _JsFile:
    def __init__(self, path: str, content: str, finds: _Finds) -> None:
        self.path, self.finds = path, finds
        self.source = strip_comments(content)
        self.code, strings = split_strings(self.source)
        self.strings = sorted(strings, key=lambda string: string.start)
        self.starts = [string.start for string in self.strings]
        self.lines = [m.start() for m in re.finditer("\n", content)]
        self.library = self.chat_library = False
        self.declared: dict[str, bool | None] = {}

    def use(self, at: int, evidence: str) -> ModelUse:
        return ModelUse(self.path, bisect_left(self.lines, at) + 1, " ".join(evidence.split())[:200])

    def read(self) -> None:
        named = self._read_strings()
        self._read_requests(named)
        self._read_model_calls()
        if _CHAT_ROUTE_FILE_RE.search(self.path):
            self.finds.served.append(self.use(0, self.path))

    # Imports, base addresses, and constants that hold an address

    def _read_strings(self) -> dict[str, str]:
        named: dict[str, str] = {}
        for string in self.strings:
            text = string.text
            if not text or len(text) > 400:
                continue
            before = self.code[max(0, string.start - 420):string.start]
            if _LOADED_BEFORE_RE.search(before):
                self._read_import(text, before, string.start)
            elif _MODEL_ADDRESS_RE.match(text):
                if _BASE_KEY_RE.search(before) and _CONSTRUCTED_RE.search(before):
                    self.finds.access.uses.append(self.use(string.start, text))
                for pattern in (_ASSIGNED_RE, _KEY_RE, _TABLE_RE):
                    owner = pattern.search(before)
                    if owner:
                        named[owner.group(1)] = text
                        self.finds.addresses.setdefault(owner.group(1), text)
        return named

    def _read_import(self, text: str, before: str, at: int) -> None:
        if text.startswith((".", "@/", "~/", "$lib/", "#")):
            self.finds.imports.setdefault(self.path, set()).add(_stem(text))
            return
        specifier = _JS_SPECIFIER_RE.match(text)
        name = _JS_VERSION_RE.sub("", specifier.group(1) if specifier else text)
        if _JS_LIBRARY_RE.fullmatch(name) and not _TYPE_ONLY_RE.search(before):
            self.library = True
            self.chat_library = self.chat_library or bool(_JS_CHAT_LIBRARY_RE.fullmatch(name))
            self.finds.access.uses.append(self.use(at, f"import '{text}'"))

    # Requests

    def _read_requests(self, named: dict[str, str]) -> None:
        model_calls = 0
        for call in _CALL_RE.finditer(self.code):
            callee = call.group(1) or "." + call.group(2)
            receiver, _, verb = callee.rpartition(".")
            if verb == "get":
                if not _HTTP_RECEIVER_RE.search(receiver):
                    continue
            elif not _REQUESTER_RE.search(verb):
                continue
            region = self._first_argument(call.end())
            texts = [
                string.text for string in self._strings_in(call.end(), region)
                if not self.code.startswith("{", call.end()) or _URL_KEY_RE.search(self.code[max(0, string.start - 30):string.start])
            ]
            names = frozenset(_IDENT_RE.findall(self.code[call.end():region]))
            address = next((text for text in texts if _MODEL_ADDRESS_RE.match(text)), None)
            address = address or next((named[name] for name in sorted(names) if name in named), None)
            # `fetch(BASE + '/chat/completions')`: the path that is asked for decides, not the base
            asked = next((text for text in texts if _CHAT_PATH_RE.search(text)), address)
            if address and asked and model_calls < _MAX_MODEL_CALLS:
                model_calls += 1
                fields = _ONE_TEXT_FIELDS if _RESPONSES_PATH_RE.search(asked) else _HISTORY_FIELDS
                use = self.use(call.start(), asked)
                self.finds.access.uses.append(use)
                if _CHAT_PATH_RE.search(asked) and self._history(call.end() - 1, fields):
                    self.finds.access.chats.append(use)
                continue
            route = next((text for text in texts if _OWN_CHAT_ROUTE_RE.fullmatch(text)), None)
            if route:
                sends = _SENDS_RE.search(verb) or _METHOD_OPTION_RE.search(self.source[region:region + 300])
                if sends and self._history(call.end() - 1, _HISTORY_FIELDS) is not False:
                    kind = self.finds.served if _SERVER_RE.match(receiver.rpartition(".")[2]) else self.finds.called
                    kind.append(self.use(call.start(), route))
            elif names and len(self.finds.open) < 500:
                history = self._history(call.end() - 1, _HISTORY_FIELDS) if model_calls < _MAX_MODEL_CALLS else None
                model_calls += 1
                self.finds.open.append(_Request(names, self.use(call.start(), self.code[call.start():region]), history))

    def _first_argument(self, start: int) -> int:
        """End of the first argument of a call whose ``(`` stands just before ``start``."""
        depth = 0
        for token in _ARGUMENT_TOKEN_RE.finditer(self.code, start, start + 700):
            mark = token.group(0)
            if mark in "([{":
                depth += 1
                if depth > 12:  # `fetch(fetch(fetch(`: no address is built like this
                    return token.start()
            elif mark == "," and not depth:
                return token.start()
            elif mark in ")]}":
                depth -= 1
                if depth < 0:
                    return token.start()
        return min(len(self.code), start + 700)

    def _strings_in(self, start: int, end: int) -> Iterator:
        for index in range(bisect_left(self.starts, start), bisect_left(self.starts, end)):
            yield self.strings[index]

    # Calls of a model library

    def _read_model_calls(self) -> None:
        workers = _WORKERS_AI_RE.search(self.code)
        if workers and "@cf/" in self.source:
            self.library = True
            self.finds.access.uses.append(self.use(workers.start(), "AI.run('@cf/...')"))
        if not self.library:
            return
        found = _JS_SESSION_RE.search(self.code) or (_JS_CHAT_HOOK_RE.search(self.code) if self.chat_library else None)
        if found is None:
            for number, call in enumerate(_JS_MODEL_CALL_RE.finditer(self.code)):
                if number >= _MAX_MODEL_CALLS:
                    break
                name = call.group(0)
                fields = _ONE_TEXT_FIELDS if "esponses" in name else {"contents"} if "Content" in name else {"messages", "chatHistory", "chat_history", "history"}
                if self._history(call.end() - 1, fields):
                    found = call
                    break
        if found:
            self.finds.access.chats.append(self.use(found.start(), self.source[found.start():found.start() + 60]))

    # Is the history something the code did not write?

    def _history(self, opener: int, fields: frozenset[str] | set[str]) -> bool | None:
        """For the call or object that opens at ``opener``: True, False, or None when it names no history."""
        body = None
        stack: list[bool] = []  # one entry per open bracket: may a field of the request stand in it?
        for token in _FIELD_TOKEN_RE.finditer(self.code, opener, opener + _MAX_CALL_CHARS):
            mark = token.group(0)
            if mark in ("(", "[", "{"):
                before = self.code[max(0, token.start() - 40):token.start()].rstrip()
                inside = all(stack)
                if mark == "[" or (mark == "{" and before.endswith((">", ")"))):
                    inside = False  # an element of a list, or the body of a function
                elif mark == "(" and stack and not before.endswith("stringify"):
                    inside = False
                stack.append(inside)
            elif mark in (")", "]", "}"):
                stack.pop()
                if not stack:
                    break
            elif stack and stack[-1]:
                before = self.code[max(0, token.start() - 400):token.start()].rstrip()
                if not before.endswith(("{", ",", "(")):
                    continue
                name = token.group(1)
                value = self.code[token.end():token.end() + _VALUE_CHARS].lstrip()
                if name in fields:
                    return self._written_elsewhere(name, value, token.end())
                if name in ("body", "data") and body is None:
                    given = re.match(r":\s*(?:JSON\s*\.\s*stringify\s*\(\s*)?([A-Za-z_$][\w$]{0,60})\s*[,)}]", value)
                    body = given.group(1) if given else name if value[:1] in ",}" else None
        if body:
            made = re.search(
                rf"(?<![\w$.]){re.escape(body)}\s*(?::[^=;\n]{{1,80}})?=\s*(?:JSON\s*\.\s*stringify\s*\(\s*)?(?=\{{)", self.code[:opener][-20_000:]
            )
            if made:
                offset = max(0, opener - 20_000)
                return self._history(offset + made.end(), fields)
            if _HISTORY_WORD_RE.search(body):  # `body: messages`
                return True
        return None

    def _written_elsewhere(self, name: str, value: str, at: int) -> bool:
        if not value.startswith(":"):
            return name not in _ONE_TEXT_FIELDS and self._handed_in(name)  # `messages,`
        value = value[1:].lstrip()
        if value.startswith("["):
            return self._spreads(self.code.index("[", at))
        expression = re.split(r"[,}\n]", value, maxsplit=1)[0]
        if name not in _ONE_TEXT_FIELDS and re.fullmatch(r"[A-Za-z_$][\w$]{0,60}\s*", expression):
            return self._handed_in(expression.strip())
        # `chat.messages`, `history.slice(-9)`, `toModel(messages)`; not `buildPrompt(text)` or `messages.join()`
        inner = expression.partition("(")[2] if re.match(r"[\w$]{1,60}\(", expression) else expression
        return bool(_HISTORY_WORD_RE.search(inner)) and ".join(" not in inner

    def _spreads(self, opener: int) -> bool:
        """`[...history, { role: "user" }]`: a spread in the list itself, not deeper."""
        depth = 0
        for token in _SPREAD_RE.finditer(self.code, opener, opener + _MAX_CALL_CHARS):
            mark = token.group(0)
            if mark == "...":
                if depth == 1:
                    return True
            elif mark in "([{":
                depth += 1
            else:
                depth -= 1
                if not depth:
                    break
        return False

    def _handed_in(self, name: str) -> bool:
        """A list called ``name`` that this file does not simply write out. Worked out once per name."""
        known = self.declared.get(name)
        if known is not None:
            return known
        answer = True
        written = re.search(rf"\b(const|let|var)\s+{re.escape(name)}\s*(?::[^=;\n]{{1,80}})?=\s*(?=\[)", self.code)
        if written and not self._spreads(written.end()):
            # Written here. It is a history only if it lives on between calls: declared at the
            # top of the file and added to. A list inside a function is one agent run.
            at_top = self.code.rfind("\n", 0, written.start()) + 1 == written.start() or self.code[:written.start()].count("{") == self.code[:written.start()].count("}")
            answer = at_top and bool(re.search(rf"(?<![\w$.]){re.escape(name)}\s*\.\s*(?:push|unshift|splice)\s*\(", self.code))
        self.declared[name] = answer
        return answer


# ─── Python ─────────────────────────────────────────────────────────────

_PY_REQUESTS = frozenset({"get", "post", "put", "request", "stream", "urlopen", "Request", "ws_connect", "connect", "aconnect_sse"})
_PY_ROUTES = frozenset({"post", "put", "route", "websocket", "api_route", "path", "re_path", "add_url_rule", "add_api_route"})
_PY_SESSION_RE = re.compile(r"(?:^|\.)(?:chats\.create|start_chat)$")
_PY_MODEL_CALLS = frozenset({
    "completion", "acompletion", "create", "parse", "stream", "chat", "converse", "converse_stream", "chat_stream", "complete",
    "complete_async", "stream_async", "invoke", "ainvoke", "astream", "astream_events", "run", "run_sync", "run_stream", "run_streamed", "arun",
    "generate", "agenerate", "chat_completion", "generate_content", "generate_content_async", "generate_content_stream", "text_generation",
})
_PY_WIDGETS = {"streamlit": frozenset({"chat_input", "chat_message"}), "gradio": frozenset({"ChatInterface", "Chatbot"})}
_PY_HISTORY_FIELDS = frozenset({"messages", "chat_history", "message_history", "history"})
_PY_PERSON_SPEAKS = frozenset({"input", "receive_text", "receive_json", "chat_input", "prompt"})
_BASE_KEYWORDS = frozenset({"base_url", "api_base", "azure_endpoint", "openai_api_base"})
_MAX_TEXTS = 8


def _callee(node: ast.expr) -> str:
    """`client.chat.complete` for the function of a call; calls on the way are looked through."""
    parts: list[str] = []
    current: ast.AST = node
    for _ in range(24):  # steps, not parts: `f()()()...` can be thousands of calls without a name
        if isinstance(current, ast.Attribute):
            parts.append(current.attr)
            current = current.value
        elif isinstance(current, ast.Call):
            current = current.func
        else:
            break
    if isinstance(current, ast.Name):
        parts.append(current.id)
    return ".".join(reversed(parts))


def _names_in(node: ast.AST) -> Iterator[str]:
    for count, inner in enumerate(ast.walk(node)):
        if count > 200:
            return
        if isinstance(inner, ast.Name):
            yield inner.id
        elif isinstance(inner, ast.Attribute):
            yield inner.attr
        elif isinstance(inner, ast.Constant) and isinstance(inner.value, str) and len(inner.value) < 40:
            yield inner.value


class _PyFile:
    def __init__(self, path: str, tree: ast.Module, finds: _Finds, own_modules: frozenset[str]) -> None:
        self.path, self.finds, self.own_modules = path, finds, own_modules
        self.calls: list[tuple[ast.Call, int]] = []  # with the function each stands in; 0 is the module
        self.values: dict[tuple[int, str], list[ast.expr]] = {}
        self.attributes: dict[str, list[ast.expr]] = {}
        self.parameters: set[tuple[int, str]] = set()
        self.grows: set[tuple[int, str]] = set()
        self.modules: set[str] = set()
        self.libraries: list[ModelUse] = []
        self._collect(tree)

    def _collect(self, tree: ast.Module) -> None:
        functions = 0
        pending: list[tuple[ast.AST, int]] = [(tree, 0)]
        while pending:
            node, scope = pending.pop()
            inner = scope
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                functions += 1
                inner = functions
                arguments = node.args
                positional = [*arguments.posonlyargs, *arguments.args]
                for argument in [*positional, *arguments.kwonlyargs]:
                    self.parameters.add((inner, argument.arg))
                defaults = [*zip(reversed(positional), reversed(arguments.defaults), strict=False), *zip(arguments.kwonlyargs, arguments.kw_defaults, strict=True)]
                for argument, default in defaults:
                    if default is not None:
                        self.values.setdefault((inner, argument.arg), []).append(default)
                for decorator in getattr(node, "decorator_list", ()):
                    pending.append((decorator, scope))
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    self._import(alias.name, frozenset(), node.lineno, f"import {alias.name}")
            elif isinstance(node, ast.ImportFrom):
                names = frozenset(alias.name for alias in node.names)
                if node.level:
                    self.finds.imports.setdefault(self.path, set()).update({(node.module or "").rpartition(".")[2], *names})
                else:
                    self._import(node.module or "", names, node.lineno, f"from {node.module} import {', '.join(sorted(names))}")
            elif isinstance(node, ast.Call):
                self.calls.append((node, scope))
                target = node.func
                if isinstance(target, ast.Attribute) and target.attr in ("append", "extend", "insert"):
                    if isinstance(target.value, ast.Name):
                        self.grows.add((scope, target.value.id))
                    elif isinstance(target.value, ast.Attribute):
                        self.grows.add((-1, target.value.attr))
            elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)) and node.value is not None:
                for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                    if isinstance(target, ast.Name):
                        self.values.setdefault((scope, target.id), []).append(node.value)
                        if isinstance(node, ast.AugAssign):
                            self.grows.add((scope, target.id))
                        if not scope:
                            self._offer(target.id, node.value)
                    elif isinstance(target, ast.Attribute):
                        self.attributes.setdefault(target.attr, []).append(node.value)
            decorators = {id(d) for d in getattr(node, "decorator_list", ())}
            pending += [(child, inner) for child in ast.iter_child_nodes(node) if id(child) not in decorators]

    def _import(self, module: str, names: frozenset[str], line: int, evidence: str) -> None:
        top = module.split(".")[0]
        self.modules.add(top)
        self.finds.imports.setdefault(self.path, set()).update({module.rpartition(".")[2], *names})
        if top in _PY_ORDINARY_WORDS and top in self.own_modules:
            return
        dotted = [module, *(f"{module}.{name}" for name in names)]
        known = any(
            name.startswith(_PY_LIBRARY_FAMILIES) or any(name == library or name.startswith(library + ".") for library in _PY_LIBRARIES)
            for name in dotted
        )
        if known or names & _PY_BY_NAME.get(top, frozenset()):
            self.libraries.append(ModelUse(self.path, line, evidence[:200]))

    def _offer(self, name: str, value: ast.expr) -> None:
        """A module-level constant that holds a model's address may be requested from another file."""
        for count, node in enumerate(ast.walk(value)):
            if count > 60:
                return
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and len(node.value) <= 400 and _MODEL_ADDRESS_RE.match(node.value):
                self.finds.addresses.setdefault(name, node.value)

    # The text of an address

    def _bound(self, node: ast.expr, scope: int) -> list[ast.expr] | None:
        if isinstance(node, ast.Name):
            return self.values.get((scope, node.id)) or self.values.get((0, node.id))
        if isinstance(node, ast.Attribute):
            return self.attributes.get(node.attr)
        return None

    def texts(self, node: ast.expr | None, scope: int, depth: int = 0) -> list[str]:
        """What the text of ``node`` can be, with `${}` for what is only known at run time."""
        if node is None or depth > 5:
            return ["${}"]
        if isinstance(node, ast.Constant):
            return [node.value if isinstance(node.value, str) else "${}"]
        parts: list[ast.expr | None] = []
        if isinstance(node, ast.JoinedStr):
            parts = [part.value if isinstance(part, ast.FormattedValue) else part for part in node.values[:20]]
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            parts = [node.left, node.right]
        elif isinstance(node, ast.Call) and _callee(node.func).endswith("urljoin") and len(node.args) == 2:
            return [f"{base.rstrip('/')}/{path.lstrip('/')}" for base in self.texts(node.args[0], scope, depth + 1) for path in self.texts(node.args[1], scope, depth + 1)][:_MAX_TEXTS]
        if parts:
            whole = [""]
            for part in parts:
                whole = [text + more for text in whole for more in self.texts(part, scope, depth + 1)][:_MAX_TEXTS]
            return whole
        choices: list[ast.expr] = []
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
            return [re.sub(r"%[sdr]", "${}", text) for text in self.texts(node.left, scope, depth + 1)]
        if isinstance(node, ast.IfExp):
            choices = [node.body, node.orelse]
        elif isinstance(node, ast.BoolOp):
            choices = list(node.values)
        elif isinstance(node, ast.Subscript):
            for table in self._bound(node.value, scope) or []:
                choices += [value for value in getattr(table, "values", [])[:20] if isinstance(value, ast.expr)] if isinstance(table, ast.Dict) else []
        elif isinstance(node, ast.Call):
            name = _callee(node.func)
            if name.endswith(("getenv", "environ.get")):
                choices = [*node.args[1:2], *(k.value for k in node.keywords if k.arg == "default")]
            elif name.endswith("format") and isinstance(node.func, ast.Attribute):
                return [re.sub(r"\{[^{}]{0,40}\}", "${}", text) for text in self.texts(node.func.value, scope, depth + 1)]
        else:
            choices = self._bound(node, scope) or []
        out = [text for choice in choices[:_MAX_TEXTS] for text in self.texts(choice, scope, depth + 1)]
        return out[:_MAX_TEXTS] or ["${}"]

    # Is the history something the code did not write?

    def _is_history(self, value: ast.expr | None, scope: int, loose: bool, depth: int = 0) -> bool:
        """``loose``: any list that was handed in counts, not only one that is called a history."""
        if value is None or depth > 4 or isinstance(value, (ast.Constant, ast.JoinedStr, ast.Dict)):
            return False
        if isinstance(value, (ast.List, ast.Tuple)):
            return any(isinstance(item, ast.Starred) for item in value.elts)
        if isinstance(value, ast.IfExp):
            return any(self._is_history(v, scope, loose, depth + 1) for v in (value.body, value.orelse))
        if isinstance(value, ast.BoolOp):
            return any(self._is_history(v, scope, loose, depth + 1) for v in value.values)
        if isinstance(value, ast.BinOp):
            return any(self._is_history(v, scope, loose, depth + 1) for v in (value.left, value.right))
        if isinstance(value, ast.Name):
            here = self.values.get((scope, value.id))
            if (scope, value.id) in self.parameters:
                return loose or bool(_HISTORY_WORD_RE.search(value.id))
            if here:
                if (scope, value.id) in self.grows and self._a_person_speaks(scope):
                    return True
                return any(self._is_history(v, scope, loose, depth + 1) for v in here)
            kept = self.values.get((0, value.id))
            if kept:
                return any(name == value.id and where for where, name in self.grows) or any(self._is_history(v, 0, loose, depth + 1) for v in kept)
            return loose or bool(_HISTORY_WORD_RE.search(value.id))
        if isinstance(value, ast.Attribute):
            if value.attr in self.attributes and (-1, value.attr) not in self.grows:
                return any(self._is_history(v, scope, loose, depth + 1) for v in self.attributes[value.attr])
            return loose or bool(_HISTORY_WORD_RE.search(value.attr))
        # The name of a function says nothing: `build_messages(text)` writes one prompt.
        looked_at: list[ast.AST] = [value]
        if isinstance(value, ast.Call):
            looked_at = [*value.args, *(k.value for k in value.keywords)]
            if isinstance(value.func, ast.Attribute):
                looked_at.append(value.func.value)
        elif isinstance(value, ast.ListComp):
            looked_at = [generator.iter for generator in value.generators]
        return any(_HISTORY_WORD_RE.search(name) for node in looked_at for name in _names_in(node))

    def _a_person_speaks(self, scope: int) -> bool:
        return any(where == scope and _callee(call.func).rpartition(".")[2] in _PY_PERSON_SPEAKS for call, where in self.calls)

    def history(self, call: ast.Call, scope: int, one_text: bool = False) -> bool | None:
        """For a model call or a request: True, False, or None when it names no history."""
        fields: list[tuple[str, ast.expr]] = [(k.arg, k.value) for k in call.keywords if k.arg]
        bodies = [*(k.value for k in call.keywords if k.arg in ("json", "data", "content", "body", "input", None)), *call.args[:3]]
        for body in bodies:
            if isinstance(body, ast.Call) and _callee(body.func).endswith("dumps") and body.args:
                body = body.args[0]
            for made in self._bound(body, scope) or [body]:
                if isinstance(made, ast.Dict):
                    fields += [(key.value, value) for key, value in zip(made.keys, made.values, strict=True) if isinstance(key, ast.Constant) and isinstance(key.value, str)]
        answers = [
            self._is_history(value, scope, loose=name in _PY_HISTORY_FIELDS) for name, value in fields
            if name in _PY_HISTORY_FIELDS or name == "contents" or (one_text and name == "input")
        ]
        return any(answers) if answers else None

    def read(self) -> None:
        finds = self.finds
        finds.access.uses += self.libraries
        for call, scope in self.calls:
            name = _callee(call.func)
            receiver, _, last = name.rpartition(".")
            if last in ("client", "resource"):
                service = [*call.args[:1], *(k.value for k in call.keywords if k.arg == "service_name")]
                if any(text in ("bedrock-runtime", "bedrock-agent-runtime") for node in service for text in self.texts(node, scope)):
                    self.libraries.append(ModelUse(self.path, call.lineno, f"{name}('bedrock-runtime')"))
                    finds.access.uses.append(self.libraries[-1])
            for keyword in call.keywords:
                if keyword.arg in _BASE_KEYWORDS and any(_MODEL_ADDRESS_RE.match(text) for text in self.texts(keyword.value, scope)):
                    finds.access.uses.append(ModelUse(self.path, call.lineno, f"{name}({keyword.arg}=...)"))
                elif keyword.arg == "prefix" and last in ("APIRouter", "Blueprint") and any(_OWN_CHAT_ROUTE_RE.fullmatch(t) for t in self.texts(keyword.value, scope)):
                    finds.served.append(ModelUse(self.path, call.lineno, f"{name}(prefix=...)"))
            if last in _PY_REQUESTS and (last != "get" or _HTTP_RECEIVER_RE.search(receiver)):
                if self._read_request(call, scope):
                    continue
            if last in _PY_ROUTES and call.args:
                route = next((text for text in self.texts(call.args[0], scope) if text and _OWN_CHAT_ROUTE_RE.fullmatch(text)), None)
                if route and self.history(call, scope) is not False:
                    server = _SERVER_RE.match(receiver.rpartition(".")[2]) or last in ("path", "re_path", "route", "websocket")
                    (finds.served if server else finds.called).append(ModelUse(self.path, call.lineno, route))
        self._read_chat()

    def _read_request(self, call: ast.Call, scope: int) -> bool:
        targets = [*call.args[:2], *(k.value for k in call.keywords if k.arg == "url")]
        for target in targets:
            for text in self.texts(target, scope):
                if "/" in text and len(text) <= 400:
                    use = ModelUse(self.path, call.lineno, text[:200])
                    if self.finds.request(text, use, self.history(call, scope, one_text=bool(_RESPONSES_PATH_RE.search(text)))):
                        return True
            unknown = frozenset(_names_in(target)) if isinstance(target, (ast.Name, ast.Attribute, ast.JoinedStr, ast.BinOp)) else frozenset()
            if unknown and len(self.finds.open) < 500:
                self.finds.open.append(_Request(unknown, ModelUse(self.path, call.lineno, f"{_callee(call.func)}("), self.history(call, scope)))
        return False

    def _read_chat(self) -> None:
        for call, scope in self.calls:
            name = _callee(call.func)
            last = name.rpartition(".")[2]
            widget = any(module in self.modules and last in names for module, names in _PY_WIDGETS.items())
            talks = bool(self.libraries) and (
                "chainlit" in self.modules
                or bool(_PY_SESSION_RE.search(name))
                or (last in _PY_MODEL_CALLS and bool(self.history(call, scope, one_text="responses" in name)))
            )
            if widget or talks:
                self.finds.access.chats.append(ModelUse(self.path, call.lineno, f"{name}("))
                return


# ─── The whole project ──────────────────────────────────────────────────


def _read_dependencies(path: str, content: str, finds: _Finds) -> None:
    """A runtime dependency says it for front ends whose component files are not read (.vue, .svelte)."""
    try:
        manifest = json.loads(content)
    except (ValueError, RecursionError):
        return
    declared = manifest.get("dependencies") if isinstance(manifest, dict) else None
    for name in declared if isinstance(declared, dict) else ():
        if _JS_LIBRARY_RE.fullmatch(name):
            line = content.count("\n", 0, max(0, content.find(f'"{name}"'))) + 1
            finds.access.uses.append(ModelUse(path, line, f'"{name}" in dependencies'))


def model_access(ctx: AnalyzerContext) -> ModelAccess:
    """Every place the product's own code talks to a language model, read once per scan."""
    cached = ctx._scratch.get("model_access")
    if cached is not None and cached[0] == len(ctx.files):
        access: ModelAccess = cached[1]
        return access
    finds = _Finds()
    own_modules = frozenset(part for path in ctx.file_list if path.endswith(".py") for part in path[:-3].split("/"))
    for path, content in product_files(ctx):
        low = path.lower()
        if is_test_path(path) or _NOT_PRODUCT_RE.search(path):
            continue
        if low.rpartition("/")[2] == "package.json":
            _read_dependencies(path, content, finds)
        elif low.endswith(".py"):
            tree = _cached_ast(ctx, path, content) if _worth_reading(content) else None
            if tree is not None:
                try:
                    _PyFile(path, tree, finds, own_modules).read()
                except RecursionError:  # a tree built to be deep; the other files still count
                    continue
        elif low.endswith(JS_EXTENSIONS) and len(content) <= _MAX_SOURCE_CHARS:  # a larger file is a bundle
            if _worth_reading(content) or _CHAT_ROUTE_FILE_RE.search(path):
                _JsFile(path, content, finds).read()
    # No reader for these languages: a library or an address in the code, comments aside, is taken as a use.
    for pattern in (_OTHER_LIBRARY, _MODEL_HOST + r"|:11434\b|/chat/completions\b"):
        for path, line in search_code_files(ctx, pattern, mask_strings=False):
            if path.lower().endswith(_OTHER_LANGUAGES) and not is_test_path(path):
                finds.access.uses.append(ModelUse(path, 0, line))
    access = finds.finish()
    ctx._scratch["model_access"] = (len(ctx.files), access)
    return access


__all__ = ["ModelAccess", "ModelUse", "model_access"]
