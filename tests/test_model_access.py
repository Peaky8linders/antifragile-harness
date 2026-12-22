"""A product that talks to a language model is in scope, whichever provider it uses.

On 21 December 2026, 18 of 19 common ways to build a chat raised no Art. 50(1)
finding, and 14 of them were not even seen as an AI system, so the scan told the
founder the Act does not apply. The engine knew OpenAI, Anthropic and LangChain
by name, and nothing about Gemini, Vercel's AI SDK, Bedrock from JavaScript or a
plain HTTP request to a model.

The second half holds what must stay out: code that names a model API without
calling it, and AI features that are not a conversation.
"""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from scanner.analyzers._base import AnalyzerContext
from scanner.analyzers._model_access import model_access
from scanner.orchestrator import scan_project

SERVER = "import { generateText } from 'ai';\nexport const tag = (t) => generateText({ model, prompt: `Three tags for ${t}` });\n"

CHATS: dict[str, dict[str, str]] = {
    "vercel ai sdk, react": {"app/page.tsx": (
        "'use client';\nimport { useChat } from '@ai-sdk/react';\nexport default function Page() {\n"
        "  const { messages, sendMessage } = useChat();\n  return <ul>{messages.map(m => <li key={m.id}>{m.role}</li>)}</ul>;\n}\n"
    )},
    "vercel ai sdk, route": {"app/api/chat/route.ts": (
        "import { openai } from '@ai-sdk/openai';\nimport { streamText, convertToModelMessages } from 'ai';\n"
        "export async function POST(req: Request) {\n  const { messages } = await req.json();\n"
        "  const result = streamText({ model: openai('gpt-5'), messages: convertToModelMessages(messages) });\n"
        "  return result.toUIMessageStreamResponse();\n}\n"
    )},
    "fetch to our own chat route": {
        "server/tag.ts": SERVER,
        "src/widget.ts": "export const send = (text: string) => fetch('/api/chat', { method: 'POST', body: text });\n",
    },
    "a wrapper around fetch, with a base": {
        "server/tag.ts": SERVER,
        "src/api.ts": "export const ask = (q: string) => authFetch(`${API_BASE}/api/chat`, { method: 'POST', body: q });\n",
    },
    "fetch to openai": {"src/api.js": (
        "export const ask = (messages) => fetch('https://api.openai.com/v1/chat/completions', {\n"
        "  method: 'POST', headers, body: JSON.stringify({ model: 'gpt-5', messages }),\n});\n"
    )},
    "a constant address": {"src/api.js": (
        "const URL = 'https://api.openai.com/v1/chat/completions';\n"
        "export const ask = (messages) => axios.post(URL, { model: 'gpt-5', messages });\n"
    )},
    "a constant base": {"src/api.ts": (
        "const BASE = process.env.LLM_URL ?? 'https://api.openai.com/v1';\n"
        "export const ask = (messages) => fetch(`${BASE}/chat/completions`, { method: 'POST', body: messages });\n"
    )},
    "axios with an options object": {"src/api.js": (
        "export const ask = (messages) => axios({ method: 'post', url: 'https://api.openai.com/v1/chat/completions', data: messages });\n"
    )},
    "openai responses": {"src/api.js": "const r = await fetch('https://api.openai.com/v1/responses', { body: JSON.stringify({ model, input: history }) });\n"},
    "anthropic over http": {"src/api.js": (
        "const body = JSON.stringify({ model, messages: [...history, { role: 'user', content: text }] });\n"
        "const r = await fetch('https://api.anthropic.com/v1/messages', { method: 'POST', body });\n"
    )},
    "ollama over http": {"src/api.js": "const r = await fetch('http://localhost:11434/api/chat', { body: JSON.stringify({ messages: chat.messages }) });\n"},
    "gemini, typescript": {"src/bot.ts": (
        "import { GoogleGenAI } from '@google/genai';\nconst chat = new GoogleGenAI({}).chats.create({ model: 'gemini-3-pro' });\n"
    )},
    "bedrock, typescript": {"src/b.ts": (
        "import { ConverseCommand } from '@aws-sdk/client-bedrock-runtime';\n"
        "export const ask = (messages) => client.send(new ConverseCommand({ modelId, messages }));\n"
    )},
    "ollama, typescript": {"src/o.ts": "import ollama from 'ollama';\nconst r = await ollama.chat({ model: 'llama4', messages });\n"},
    "mistral, typescript": {"src/m.ts": (
        "import { Mistral } from '@mistralai/mistralai';\nconst r = await client.chat.complete({ model: 'mistral-large-latest', messages });\n"
    )},
    "requests to openai": {"app/bot.py": (
        "import requests\n\n\ndef ask(messages):\n"
        "    return requests.post('https://api.openai.com/v1/chat/completions', json={'messages': messages}).json()\n"
    )},
    "a constant address, python": {"app/bot.py": (
        "import httpx\n\nURL = 'https://api.anthropic.com/v1/messages'\n\n\ndef ask(messages):\n"
        "    return httpx.post(URL, json={'messages': messages}).json()\n"
    )},
    "a base from the environment, python": {"app/bot.py": (
        "import os\nimport httpx\n\nBASE = os.getenv('LLM_URL', 'https://api.openai.com/v1')\n\n\nasync def ask(client, messages):\n"
        "    return await client.post(f'{BASE}/chat/completions', json={'messages': messages})\n"
    )},
    "litellm": {"app/bot.py": (
        "from litellm import completion\n\n\ndef ask(messages):\n    return completion(model='gpt-5', messages=messages)\n"
    )},
    "a history kept in a list": {"app/bot.py": (
        "from litellm import completion\n\nmessages = [{'role': 'system', 'content': RULES}]\n\n\ndef ask(text):\n"
        "    messages.append({'role': 'user', 'content': text})\n    return completion(model='gpt-5', messages=messages)\n"
    )},
    "gemini, python": {"app/bot.py": (
        "from google import genai\n\nchat = genai.Client().chats.create(model='gemini-3-pro')\nprint(chat.send_message('hi').text)\n"
    )},
    "gemini, older python sdk": {"app/bot.py": (
        "import google.generativeai as genai\n\nchat = genai.GenerativeModel('gemini-pro').start_chat()\n"
    )},
    "bedrock, python": {"app/bot.py": (
        "import boto3\n\nclient = boto3.client('bedrock-runtime')\n\n\ndef ask(messages):\n"
        "    return client.converse(modelId='x', messages=messages)\n"
    )},
    "streamlit": {"app/ui.py": (
        "import anthropic\nimport streamlit as st\n\nif prompt := st.chat_input('Ask'):\n    st.chat_message('user').write(prompt)\n"
    )},
    "gradio": {"app/ui.py": "import gradio as gr\nimport openai\n\ngr.ChatInterface(fn=answer).launch()\n"},
    "chainlit": {"app/ui.py": "import chainlit as cl\n\n\n@cl.on_message\nasync def main(message):\n    await cl.Message(content='hi').send()\n"},
    "fastapi chat route": {"app/main.py": (
        "from fastapi import FastAPI\nimport google.generativeai as genai\n\napp = FastAPI()\n\n\n@app.post('/chat')\n"
        "async def talk(body: dict):\n    return genai.GenerativeModel('gemini-pro').generate_content(body['q']).text\n"
    )},
}

# In scope, because a model is called, but nobody is talking to it.
AI_BUT_NO_CHAT: dict[str, dict[str, str]] = {
    "tags from a title": {"src/tag.ts": SERVER},
    "gemini summary": {"app/sum.py": (
        "from google import genai\n\n\ndef summarise(text):\n    return genai.Client().models.generate_content(model='gemini-3-pro', contents=text)\n"
    )},
    "embeddings over http": {"src/e.ts": "const r = await fetch('https://api.openai.com/v1/embeddings', { method: 'POST', body });\n"},
    # Three real files a first version of this check reported: each sends one prompt the code wrote.
    "an evaluation script": {"evals/judge.mjs": (
        "const res = await fetch('https://api.anthropic.com/v1/messages', {\n  method: 'POST',\n  body: JSON.stringify({\n"
        "    model: MODEL,\n    system: systemPrompt,\n    messages: [{ role: 'user', content: artifact }],\n  }),\n});\n"
    )},
    "a constant with one prompt": {"src/grade.ts": (
        "const API = 'https://api.openai.com/v1/chat/completions';\n"
        "const messages = [{ role: 'system', content: RULES }, { role: 'user', content: sketch }];\n"
        "export const grade = () => fetch(API, { method: 'POST', body: JSON.stringify({ model, messages }) });\n"
    )},
    "one prompt through litellm": {"app/tag.py": (
        "from litellm import completion\n\n\ndef tag(text):\n"
        "    messages = [{'role': 'system', 'content': RULES}, {'role': 'user', 'content': text}]\n"
        "    return completion(model='gpt-5', messages=messages)\n"
    )},
    "one prompt over http, python": {"app/tag.py": (
        "import requests\n\n\ndef tag(text):\n    payload = {'model': 'gpt-5', 'messages': [{'role': 'user', 'content': text}]}\n"
        "    return requests.post('https://api.openai.com/v1/chat/completions', json=payload).json()\n"
    )},
    "one prompt to ollama": {"src/o.ts": (
        "import ollama from 'ollama';\nconst r = await ollama.chat({ model: 'llama4', messages: [{ role: 'user', content: doc }] });\n"
    )},
    "a link to the team chat": {"server/tag.ts": SERVER, "src/Nav.tsx": "export const N = () => <a href='/chat'>Talk to our team</a>;\n"},
    "a route that only starts with chat": {"server/tag.ts": SERVER, "src/x.ts": "export const s = () => fetch('/api/chatter-stats');\n"},
}

# A model API is named, never called.
NOT_AI: dict[str, dict[str, str]] = {
    "an allow-list": {"src/csp.ts": (
        "export const CONNECT = ['https://api.openai.com/v1/chat/completions', 'https://example.com'];\nfetch('/health');\n"
    )},
    "a detector's rule": {"src/scan.ts": (
        "const RULES = [{ id: 'raw-request', "
        "fix: \"Do not call fetch('https://api.openai.com/v1/chat/completions') from the browser\" }];\n"
    )},
    "a table of vendors": {"app/kb.py": "VENDORS = {'openai': 'https://api.openai.com/v1/chat/completions'}\n"},
    "a constant nobody requests": {"src/links.ts": "export const DOCS = 'https://api.openai.com/v1/chat/completions';\nfetch(`/health`);\n"},
    "team chat without a model": {"src/chat.ts": "export const send = (t: string) => fetch('/api/chat', { method: 'POST', body: t });\n"},
    "our own hook called useChat": {"src/Room.ts": "import { useChat } from './room';\nexport const r = useChat('general');\n"},
    "a comment": {"src/a.ts": "// fetch('https://api.openai.com/v1/chat/completions')\n/* import ai from 'ai' */\nexport const a = 1;\n"},
    "a package that ends in ai": {"src/a.ts": "import x from './ai';\nimport y from 'fast-ai-utils';\nexport const a = x(y);\n"},
    "a test": {"tests/test_bot.py": "import litellm\n\nlitellm.completion(messages=[])\n"},
}


def _scan(tmp_path: Path, files: dict[str, str]):
    for rel, text in files.items():
        target = tmp_path / "app" / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    result = scan_project(tmp_path / "app")
    chat = [c for c in result.components if c.matched_pattern == "art50_no_ai_disclosure"]
    return result, chat


@pytest.mark.parametrize("name", CHATS)
def test_a_chat_is_found_and_in_scope(tmp_path: Path, name: str) -> None:
    result, chat = _scan(tmp_path, CHATS[name])
    assert result.is_ai_system, "the Act was reported as not applying"
    assert len(chat) == 1
    # The finding names a file that holds the chat, never the helper next to it.
    assert chat[0].file_path == list(CHATS[name])[-1]


@pytest.mark.parametrize("name", AI_BUT_NO_CHAT)
def test_a_model_call_that_is_no_conversation_is_in_scope_without_a_chat_finding(tmp_path: Path, name: str) -> None:
    result, chat = _scan(tmp_path, AI_BUT_NO_CHAT[name])
    assert result.is_ai_system
    assert chat == []


@pytest.mark.parametrize("name", NOT_AI)
def test_naming_a_model_api_is_not_using_one(tmp_path: Path, name: str) -> None:
    result, chat = _scan(tmp_path, NOT_AI[name])
    assert not result.is_ai_system, result.ai_system_signals
    assert chat == []


def test_the_finding_names_the_line(tmp_path: Path) -> None:
    (chat,) = _scan(tmp_path, CHATS["litellm"])[1]
    assert (chat.file_path, chat.line_number) == ("app/bot.py", 5)


def test_a_notice_answers_the_new_findings_too(tmp_path: Path) -> None:
    files = {**CHATS["vercel ai sdk, react"], "app/Notice.tsx": (
        "export const Notice = () => <p>You are chatting with an AI assistant.</p>;\n"
    )}
    assert _scan(tmp_path, files)[1] == []


@pytest.mark.parametrize("unit", ["fetch(", "`${", "'https://api.openai.com/v1'", "import 'ai'", "a.", "URL = ", "/chat/", "useChat<", "\\", "x '"])
def test_a_crafted_file_does_not_stall_it(unit: str) -> None:
    text = "import { useChat } from '@ai-sdk/react';\n" + unit * (200_000 // len(unit))
    start = time.perf_counter()
    model_access(AnalyzerContext(files={"src/a.ts": text}, file_list=["src/a.ts"]))
    assert time.perf_counter() - start < 20  # a second or two; room for a busy machine, far from the minutes of a square
