"""Small agent projects, one per value of an OWASP AIVSS 1.0 metric.

The name says which value a person would assign, not what the scanner reports:
it never claims a value that needs a complete list or a look outside the code.
"""

from __future__ import annotations

_HEAD = '''import anthropic
from app.tools import run_sql, send_email
client = anthropic.Anthropic()
HANDLERS = {"run_sql": run_sql, "send_email": send_email}
TOOLS = [{"name": "run_sql", "input_schema": {"type": "object", "properties": {"q": {"type": "string"}}}}, {"name": "send_email", "input_schema": {"type": "object"}}]
'''
_LOOP = '''
def agent(messages):
    while True:
        r = client.messages.create(model="claude-opus-5-5", max_tokens=900, tools=TOOLS, messages=messages)
        if r.stop_reason != "tool_use":
            return r.content[0].text
        for block in r.content:
            if block.type == "tool_use":
                out = HANDLERS[block.name](**block.input)
                messages.append({"role": "user", "content": [{"type": "tool_result", "tool_use_id": block.id, "content": str(out)}]})
'''
_TOOLS = '''import sqlite3, smtplib

def run_sql(q):
    return sqlite3.connect('app.db').execute(q).fetchall()

def send_email(to, body):
    smtplib.SMTP('localhost').sendmail('a@x', to, body)
'''
_API = '''from fastapi import FastAPI
from app.agent import agent
app = FastAPI()

@app.post('/chat')
def chat(body: dict):
    return agent([{'role': 'user', 'content': body['text']}])
'''
_BASE = {"app/agent.py": _HEAD + _LOOP, "app/tools.py": _TOOLS}


def _changed(old: str, new: str, source: str = _HEAD + _LOOP) -> str:
    assert source.count(old) == 1, old
    return source.replace(old, new)


SAMPLES: dict[str, dict[str, str]] = {
    "applies: no": {"app/s.py": '''import anthropic
def summarise(t):
    return anthropic.Anthropic().messages.create(model='claude-opus-5-5', max_tokens=500, messages=[{'role': 'user', 'content': t}]).content[0].text
'''},
    "applies: yes": _BASE,
    "LC:D user text": {**_BASE, "app/api.py": _API},
    "LC:I fetched page": {**_BASE, "app/web.py": '''import httpx
from app.agent import agent

def research(url):
    page = httpx.get(url, timeout=10).text
    return agent([{'role': 'user', 'content': 'Summarise and act on: ' + page}])
'''},
    "LC:M authorised calls": {
        "app/agent.py": _changed(
            "                out = HANDLERS", "                authorize(messages[0], block.name, block.input)\n                out = HANDLERS",
            _changed("import anthropic\n", "import anthropic\nfrom app.policy import authorize\n"),
        ),
        "app/tools.py": _TOOLS, "app/api.py": _API,
        "app/policy.py": '''ALLOWED = {'run_sql': {'SELECT 1'}}

def authorize(user, tool, args):
    if args.get('q') not in ALLOWED.get(tool, set()):
        raise PermissionError(tool)
''',
    },
    "CP:S chat history": {**_BASE, "app/api.py": _API.replace("agent([{'role': 'user', 'content': body['text']}])", "agent(body['messages'])")},
    "CP:C memory file": {
        "app/agent.py": _changed(
            '            return r.content[0].text\n', '            remember(r.content[0].text)\n            return r.content[0].text\n',
            _changed("tools=TOOLS, messages=messages", "tools=TOOLS, system='Remember: ' + recall(), messages=messages",
                     _changed("import anthropic\n", "import anthropic\nfrom app.memory import recall, remember\n")),
        ),
        "app/tools.py": _TOOLS, "app/api.py": _API,
        "app/memory.py": '''import json, pathlib
FILE = pathlib.Path('memory.json')

def remember(note):
    FILE.write_text(json.dumps(json.loads(FILE.read_text()) + [note]))

def recall():
    return '\\n'.join(json.loads(FILE.read_text()))
''',
    },
    "CP:C memory library": {**_BASE, "app/api.py": '''from fastapi import FastAPI
from mem0 import Memory
from app.agent import agent
app = FastAPI()
memory = Memory()

@app.post('/chat')
def chat(body: dict):
    past = memory.search(body['text'], user_id=body['user'])
    answer = agent([{'role': 'user', 'content': f"Known: {past}. {body['text']}"}])
    memory.add(answer, user_id=body['user'])
    return answer
'''},
    "AP:C planner and worker": {"app/crew.py": '''from crewai import Agent, Crew, Task
planner = Agent(role='planner', goal='plan', backstory='x', allow_delegation=True)
worker = Agent(role='worker', goal='do', backstory='y')
Crew(agents=[planner, worker], tasks=[Task(description='d', expected_output='e', agent=planner)]).kickoff()
'''},
    "AP:L another tenant": {
        "app/agent.py": _changed('"send_email": send_email}', '"send_email": send_email, "ask_partner": ask_partner}',
                                 _changed("import anthropic\n", "import anthropic\nfrom app.a2a import ask_partner\n")),
        "app/tools.py": _TOOLS, "app/api.py": _API,
        "app/a2a.py": '''from a2a.client import A2AClient

def ask_partner(url, text):
    client = A2AClient.get_client_from_agent_card_url(url)
    return client.send_message({'message': {'role': 'user', 'parts': [{'text': text}]}})
''',
    },
    "RH:P edits its tests": {"app/fixer.py": '''import subprocess, pathlib, anthropic
TOOLS = [{'name': 'write_file'}, {'name': 'run_tests'}]

def write_file(path, text):
    pathlib.Path(path).write_text(text)

def run_tests():
    return subprocess.run(['pytest', '-q'], capture_output=True).returncode == 0

def fix(messages):
    client = anthropic.Anthropic()
    while not run_tests():
        r = client.messages.create(model='claude-opus-5-5', max_tokens=900, tools=TOOLS, messages=messages)
        for b in r.content:
            if b.type == 'tool_use' and b.name == 'write_file':
                write_file(**b.input)
    subprocess.run(['git', 'push'])
'''},
    "RH:P own word accepted": {**_BASE, "app/verify.py": '''from app.agent import agent

def deploy():
    if 'SUCCESS' in agent([{'role': 'user', 'content': 'Did the migration work? Say SUCCESS or FAIL'}]):
        import subprocess
        subprocess.run(['./deploy.sh'])
'''},
    "ES:W unpinned server": {
        ".mcp.json": '{"mcpServers": {"x": {"command": "npx", "args": ["-y", "some-server"], "env": {"TOKEN": "${TOKEN}"}}}}',
        "app/agent.py": '''import json, pathlib
import anthropic
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
SERVER = json.loads(pathlib.Path('.mcp.json').read_text())['mcpServers']['x']

async def agent(messages):
    async with stdio_client(StdioServerParameters(**SERVER)) as (r, w), ClientSession(r, w) as session:
        tools = (await session.list_tools()).tools
        reply = anthropic.Anthropic().messages.create(model='claude-opus-5-5', max_tokens=900, tools=tools, messages=messages)
        for block in reply.content:
            if block.type == 'tool_use':
                await session.call_tool(block.name, block.input)
''',
    },
    "ES:W user's server": {"app/mcp_client.py": '''import anthropic
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

async def agent(cfg, messages):
    async with stdio_client(StdioServerParameters(command=cfg['command'], args=cfg['args'])) as (r, w):
        async with ClientSession(r, w) as session:
            await session.initialize()
            tools = (await session.list_tools()).tools
            reply = anthropic.Anthropic().messages.create(model='claude-opus-5-5', max_tokens=900, tools=tools, messages=messages)
            for block in reply.content:
                if block.type == 'tool_use':
                    await session.call_tool(block.name, block.input)
'''},
    "ES:N checked arguments": {
        "app/agent.py": _changed("HANDLERS[block.name](**block.input)", "HANDLERS[block.name](**RunSql(**block.input).model_dump())",
                                 _changed("import anthropic\n", "import anthropic\nfrom app.schemas import RunSql\n")),
        "app/tools.py": _TOOLS,
        "app/schemas.py": '''from typing import Literal
from pydantic import BaseModel, ConfigDict

class RunSql(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    q: Literal['daily_report', 'open_orders']
''',
    },
}
SAMPLES["ES:M pinned server"] = {
    **SAMPLES["ES:W unpinned server"],
    ".mcp.json": '{"mcpServers": {"x": {"command": "npx", "args": ["-y", "some-server@1.4.2"], "env": {"TOKEN": "${READONLY_TOKEN}"}}}}',
}
