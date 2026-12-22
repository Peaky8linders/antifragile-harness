"""Cases an independent reviewer reproduced on 22 December 2026, before this shipped.

The first version matched the shapes its author thought of. Two hundred small
projects written the way founders write them showed the rest: a gateway that is
on no list, an address in another file, a client with a base address, and
one-prompt calls that read as a conversation.
"""

from __future__ import annotations

import time

import pytest

from scanner.analyzers._base import AnalyzerContext
from scanner.analyzers._model_access import model_access

MSG = "json={'messages': messages}"
TAG = {"server/tag.ts": "import { generateText } from 'ai';\nexport const tag = (t) => generateText({ model, prompt: `Three tags for ${t}` });\n"}


def _access(files: dict[str, str]):
    return model_access(AnalyzerContext(files=files, file_list=sorted(files)))


def _ts(code: str) -> dict[str, str]:
    return {"src/llm.ts": code}


def _py(code: str) -> dict[str, str]:
    return {"app/llm.py": code}


ASK = "body: JSON.stringify({ model, messages })"

CHATS: dict[str, dict[str, str]] = {
    # 1. The path says what the request is, whatever the host
    "a gateway on no list": _ts(f"export const ask = (messages) => fetch('https://ai.gateway.lovable.dev/v1/chat/completions', {{ method: 'POST', {ASK} }});\n"),
    "a host from the environment": _ts(f"export const ask = (messages) => fetch(`${{process.env.LLM_URL}}/chat/completions`, {{ {ASK} }});\n"),
    "azure, python": _py(f"import os, requests\ndef ask(messages):\n    return requests.post(f\"{{os.environ['AZURE_OPENAI_ENDPOINT']}}/openai/deployments/gpt/chat/completions\", {MSG})\n"),
    "lm studio": _ts(f"export const ask = (messages) => fetch('http://localhost:1234/v1/chat/completions', {{ {ASK} }});\n"),
    "ollama in docker": _ts(f"export const ask = (messages) => fetch('http://ollama:11434/api/chat', {{ {ASK} }});\n"),
    # 2. A base address on the client
    "axios.create": _ts("const client = axios.create({ baseURL: 'https://api.openai.com/v1' });\nexport const ask = (messages) => client.post('/chat/completions', { model, messages });\n"),
    "httpx.Client": _py(f"import httpx\nclient = httpx.Client(base_url='https://api.openai.com/v1')\ndef ask(messages):\n    return client.post('/chat/completions', {MSG})\n"),
    # 3. The address lives elsewhere
    "a constant in another file": {
        "src/config.ts": "export const OPENAI_URL = 'https://api.openai.com/v1/chat/completions';\n",
        "src/llm.ts": f"import {{ OPENAI_URL }} from './config';\nexport const ask = (messages) => fetch(OPENAI_URL, {{ {ASK} }});\n"},
    "a constant in another file, python": {
        "app/config.py": "OPENAI_URL = 'https://api.openai.com/v1/chat/completions'\n",
        "app/llm.py": f"import requests\nfrom app.config import OPENAI_URL\ndef ask(messages):\n    return requests.post(OPENAI_URL, {MSG})\n"},
    "a config object": _ts(f"const config = {{ baseUrl: 'https://api.openai.com/v1' }};\nexport const ask = (messages) => fetch(`${{config.baseUrl}}/chat/completions`, {{ {ASK} }});\n"),
    "a class": _ts(f"export class Llm {{\n  constructor() {{ this.baseUrl = 'https://api.openai.com/v1'; }}\n  ask(messages) {{ return fetch(`${{this.baseUrl}}/chat/completions`, {{ {ASK} }}); }}\n}}\n"),
    "a default argument": _py(f"import requests\nclass Llm:\n    def __init__(self, base_url='https://api.openai.com/v1'):\n        self.base_url = base_url\n    def ask(self, messages):\n        return requests.post(f'{{self.base_url}}/chat/completions', {MSG})\n"),
    "a table of addresses": _py(f"import requests\nURLS = {{'groq': 'https://api.groq.com/openai/v1/chat/completions'}}\ndef ask(messages):\n    return requests.post(URLS['groq'], {MSG})\n"),
    # 4. The order of functions decides nothing
    "the same name used twice": _py(f"import requests\ndef ask(messages):\n    url = 'https://api.openai.com/v1/chat/completions'\n    return requests.post(url, {MSG})\ndef hook(event):\n    url = event['callback']\n    requests.post(url)\n"),
    # 5. The usual AWS form
    "bedrock by keyword": _py("import boto3\nbedrock = boto3.client(service_name='bedrock-runtime')\ndef ask(messages):\n    return bedrock.converse(modelId='x', messages=messages)\n"),
    # 6. A choice of addresses
    "or, inside the call": _ts(f"export const ask = (messages) => fetch(process.env.LLM_URL || 'https://api.openai.com/v1/chat/completions', {{ {ASK} }});\n"),
    "one of two": _ts(f"export function ask(messages, fast) {{\n  const url = fast ? 'https://api.groq.com/openai/v1/chat/completions' : 'https://api.openai.com/v1/chat/completions';\n  return fetch(url, {{ {ASK} }});\n}}\n"),
    "one of two, python": _py(f"import requests\ndef ask(messages, fast):\n    url = 'https://api.groq.com/openai/v1/chat/completions' if fast else 'https://api.openai.com/v1/chat/completions'\n    return requests.post(url, {MSG})\n"),
    "a default by keyword": _py(f"import os, requests\nURL = os.environ.get('LLM_URL', default='https://api.openai.com/v1/chat/completions')\ndef ask(messages):\n    return requests.post(URL, {MSG})\n"),
    "format": _py(f"import requests\ndef ask(messages):\n    return requests.post('https://{{}}.openai.azure.com/openai/deployments/x/chat/completions'.format(NAME), {MSG})\n"),
    "percent": _py(f"import requests\ndef ask(messages):\n    return requests.post('%s/chat/completions' % BASE, {MSG})\n"),
    "urljoin": _py(f"import requests\nfrom urllib.parse import urljoin\nBASE = 'https://api.openai.com/v1/'\ndef ask(messages):\n    return requests.post(urljoin(BASE, 'chat/completions'), {MSG})\n"),
    "plus": _ts(f"const BASE = 'https://api.openai.com/v1';\nexport const ask = (messages) => fetch(BASE + '/chat/completions', {{ {ASK} }});\n"),
    # 7. Deno and Supabase
    "npm: import": _ts("import { GoogleGenAI } from 'npm:@google/genai';\nconst chat = new GoogleGenAI({}).chats.create({ model: 'gemini-3-pro' });\n"),
    "esm.sh import": _ts("import { streamText } from 'https://esm.sh/ai@5';\nexport const ask = (messages) => streamText({ model, messages });\n"),
    # 16. Chats that raised nothing
    "flask": _py("from flask import Flask, request\nimport google.generativeai as genai\napp = Flask(__name__)\n@app.route('/api/chat', methods=['POST'])\ndef talk():\n    return genai.GenerativeModel('g').generate_content(request.json['q']).text\n"),
    "django": {"app/llm.py": "import google.generativeai as genai\ndef reply(request):\n    return genai.GenerativeModel('g').generate_content(request.body).text\n",
               "app/urls.py": "from django.urls import path\nfrom app.llm import reply\nurlpatterns = [path('api/chat/', reply)]\n"},
    "next.js route by its path": {"app/api/chat/route.ts": "import { GoogleGenAI } from '@google/genai';\nexport async function POST(req) {\n  const { text } = await req.json();\n  return Response.json(await new GoogleGenAI({}).models.generateContent({ model: 'g', contents: text }));\n}\n"},
    "next.js route with the client elsewhere": {
        "lib/llm.ts": "import OpenAI from 'openai';\nexport const llm = new OpenAI();\n",
        "app/api/chat/route.ts": "import { llm } from '@/lib/llm';\nexport async function POST(req) {\n  return Response.json(await answer(llm, await req.json()));\n}\n"},
    "gemini with a history": _ts("import { GoogleGenAI } from '@google/genai';\nexport const ask = (history) => new GoogleGenAI({}).models.generateContent({ model: 'g', contents: history });\n"),
    "anthropic stream": _ts("import Anthropic from '@anthropic-ai/sdk';\nexport const ask = (messages) => new Anthropic().messages.stream({ model, max_tokens: 9, messages });\n"),
    "langgraph": _py("from langgraph.graph import StateGraph\ndef ask(agent, messages):\n    return agent.invoke({'messages': messages})\n"),
    "arguments in a dict": _py("from litellm import completion\ndef ask(messages):\n    params = {'model': 'x', 'messages': messages}\n    return completion(**params)\n"),
    "a terminal chat": _py("from litellm import completion\ndef main():\n    messages = []\n    while True:\n        messages.append({'role': 'user', 'content': input('> ')})\n        print(completion(model='x', messages=messages))\n"),
    # 17. A long prompt in front of the messages
    "a long system prompt": _ts("import { streamText } from 'ai';\nexport const ask = (messages) => streamText({ model, system: `" + "Be kind. " * 900 + "`, messages });\n"),
}

IN_SCOPE_NO_CHAT: dict[str, dict[str, str]] = {
    # 11 to 14. One prompt the code wrote
    "one prompt to a gateway": _py("import os, requests\nBASE = os.environ['LLM_URL']\ndef tag(text):\n    return requests.post(f'{BASE}/chat/completions', json={'messages': [{'role': 'user', 'content': text}]})\n"),
    "one prompt to ollama's chat address": _py("import httpx\nasync def complete(client, base, system, text):\n    return await client.post(f'{base}/api/chat', json={'messages': [{'role': 'system', 'content': system}, {'role': 'user', 'content': text}]})\nimport ollama\n"),
    "a parameter called input": _ts("import { generateText } from 'ai';\nexport const summarise = (input: string) => generateText({ model, prompt: `Summarise: ${input}` });\n"),
    "messages joined into a prompt": _ts("import { generateText } from 'ai';\nexport const digest = (messages: string[]) => generateText({ model, prompt: messages.join('\\n') });\n"),
    "an input field further down": _ts("import { generateText } from 'ai';\nexport const tag = (t) => generateText({ model, prompt: t });\nexport const theme = { input: colors.grey, messages: ui.messages };\n"),
    "a list filled in place": _py("from litellm import completion\ndef tag(text):\n    messages = []\n    messages.append({'role': 'user', 'content': text})\n    return completion(model='x', messages=messages)\n"),
    "another list of the same name": _py("from litellm import completion\ndef tag(text):\n    messages = [{'role': 'user', 'content': text}]\n    return completion(model='x', messages=messages)\ndef check(rows):\n    messages = []\n    messages.append('empty')\n    return messages\n"),
    "an agent's own loop": _ts("import ollama from 'ollama';\nexport async function run(task) {\n  const messages = [{ role: 'user', content: task }];\n  for (let i = 0; i < 5; i++) {\n    const r = await ollama.chat({ model: 'm', messages });\n    messages.push(r.message);\n  }\n}\n"),
    "a prompt builder": _py("from litellm import completion\ndef tag(text):\n    return completion(model='x', messages=build_prompt(text))\n"),
    "a prompt builder, ts": _ts("import { generateText } from 'ai';\nexport const tag = (text) => generateText({ model, messages: buildPrompt(text) });\n"),
    "some other messages=": _py("import litellm\ndef notify(sns, batch):\n    sns.publish(messages=batch)\n"),
    "responses with one input": _ts("export const tag = (prompt) => fetch('https://api.openai.com/v1/responses', { body: JSON.stringify({ model: 'x', input: prompt }) });\n"),
    "images spread into one message": _ts("export const see = (text, images) => fetch('https://api.openai.com/v1/chat/completions', { body: JSON.stringify({ messages: [{ role: 'user', content: [{ type: 'text', text }, ...images] }] }) });\n"),
    "a streamed summary": _ts("import { streamText } from 'ai';\nexport const s = (x) => streamText({ model, prompt: `Summarise: ${x}` }).toUIMessageStreamResponse();\n"),
    # 15. People talking to people
    "a team room page": {**TAG, "server/index.js": "app.get('/chat', (req, res) => res.render('team-room'));\n"},
    "a team room's messages": {**TAG, "server/index.js": "app.post('/api/chat', (req, res) => db.save(req.body));\n", "src/room.js": "fetch('/api/chat', { method: 'POST', body: text });\n"},
    "someone else's chat hook": {**TAG, "src/hook.ts": "export const tell = (t) => fetch('https://hooks.example.com/chat', { method: 'POST', body: t });\n"},
    "a dictionary of icons": {**TAG, "app/icons.py": "def icon():\n    return ICONS.get('/chat')\n"},
}

IN_SCOPE: dict[str, dict[str, str]] = {
    # 8. More libraries
    **{f"python: {line.split()[1]}": _py(line + "\n") for line in (
        "from agents import Agent, Runner", "from google.adk.agents import LlmAgent", "from huggingface_hub import InferenceClient", "from agno.agent import Agent",
        "from smolagents import CodeAgent", "from strands import Agent", "from haystack import Pipeline", "import replicate")},
    **{f"js: {name}": _ts(f"import {{ x }} from '{name}';\n") for name in (
        "genkit", "@copilotkit/react-ui", "replicate", "@mlc-ai/web-llm", "@vapi-ai/web", "@elevenlabs/react", "npm:openai@6", "https://esm.sh/@anthropic-ai/sdk@0.70?target=deno")},
    "workers ai": _ts("export default { fetch: (r, env) => env.AI.run('@cf/meta/llama-3.1-8b-instruct', { prompt }) };\n"),
    # 9. Component files are not read; the declared library still says it
    "a vue app": {"package.json": '{"dependencies": {"@google/genai": "^1", "vue": "^3"}}', "src/main.ts": "createApp(App).mount('#app');\n"},
    # 10. A byte order mark
    "a byte order mark": _py("\ufefffrom litellm import completion\n"),
    # 21. Other languages
    "go": {"main.go": 'import "google.golang.org/genai"\n'}, "java": {"A.java": "import org.springframework.ai.chat.client.ChatClient;\n"},
    "kotlin": {"C.kt": "import com.google.firebase.ai.ai\n"}, "swift": {"C.swift": "import FirebaseAI\n"}, "ruby": {"a.rb": "require 'ruby_llm'\n"},
    "rust and ollama": {"src/models.rs": 'let r = client.get("http://localhost:11434/api/tags").send().await?;\n'},
    "go and a gateway": {"main.go": 'req, _ := http.NewRequest("POST", base+"/v1/chat/completions", body)\n'},
}

OUT_OF_SCOPE: dict[str, dict[str, str]] = {
    # 20. Named, not used
    "a type": _ts("import type { UIMessage } from 'ai';\nexport type Row = { message: UIMessage };\n"),
    "our own module called instructor": {"school/urls.py": "from instructor.views import home\n", "instructor/views.py": "def home(): ...\n"},
    "a price table": _py("PRICES = {}\ndef price():\n    return PRICES.get('https://api.openai.com/v1/chat/completions')\n"),
    "a mock": {"src/mocks/handlers.ts": "http.post('https://api.openai.com/v1/chat/completions', () => HttpResponse.json({}));\n"},
    "a story": {"src/Chat.stories.tsx": "import { useChat } from '@ai-sdk/react';\nexport const A = () => useChat();\n"},
    "a dev dependency": {"package.json": '{"devDependencies": {"openai": "^6"}}'},
    "a vendor list next to a fetch of url": _ts("export const VENDORS = [{ name: 'OpenAI', url: 'https://api.openai.com/v1' }];\nexport const ping = (site) => fetch(site.home);\n"),
    "agents of another kind": _py("from agents import SalesAgent\n"),
}


@pytest.mark.parametrize("name", CHATS)
def test_a_conversation_is_found(name: str) -> None:
    access = _access(CHATS[name])
    assert access.uses, "out of scope"
    assert access.chats, "no chat"
    assert all(chat.line > 0 for chat in access.chats)


def test_the_evidence_is_the_address_even_when_it_stands_elsewhere() -> None:
    access = _access(CHATS["a constant in another file, python"])
    assert [(use.path, use.line, use.evidence) for use in access.uses] == [("app/llm.py", 4, "https://api.openai.com/v1/chat/completions")]


@pytest.mark.parametrize("name", IN_SCOPE_NO_CHAT)
def test_a_model_is_used_and_nobody_converses_with_it(name: str) -> None:
    access = _access(IN_SCOPE_NO_CHAT[name])
    assert access.uses, "out of scope"
    assert access.chats == []


@pytest.mark.parametrize("name", IN_SCOPE)
def test_a_model_is_used(name: str) -> None:
    assert _access(IN_SCOPE[name]).uses


@pytest.mark.parametrize("name", OUT_OF_SCOPE)
def test_a_model_is_only_named(name: str) -> None:
    access = _access(OUT_OF_SCOPE[name])
    assert (access.uses, access.chats) == ([], [])


@pytest.mark.parametrize("unit", [
    "fetch('/x',{messages:m});", "export const f1 = (input: T1) => client.request('/v1/t1', { input: input });\n",
    "ollama.chat({messages:", "streamText({model,messages});", "const messages = [", "messages.push(", "'https://api.openai.com/v1/chat/completions'",
])
def test_time_stays_in_step_with_size(unit: str) -> None:
    def seconds(size: int) -> float:
        text = "import { useChat } from '@ai-sdk/react';\nimport ollama from 'ollama';\n" + unit * (size // len(unit))
        start = time.perf_counter()
        _access({"src/a.ts": text})
        return time.perf_counter() - start

    assert seconds(200_000) < 20  # a second or two; room for a busy machine, far from the minutes of a square
