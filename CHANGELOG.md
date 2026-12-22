# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.22.0] - 2026-12-22

### Added — how bad would it be if somebody hijacked your agent?

`/agent-risk` prepares a worksheet for OWASP AIVSS 1.0, published on 22 December 2026. AIVSS raises the
CVSS score of a weakness when a model decides what runs next.

- **What your code shows.** Every way into an agent in Python, TypeScript or JavaScript, and a value only
  where a line shows it: who can steer it, what it remembers, which agents act on it, whether it can change
  what judges it, and how its MCP servers are started.
- **What only you can answer.** One question for everything else, asked once. The new `agent-risk-rating`
  skill goes through them with you, and through the CVSS vector for an agent.
- **Nothing is passed over.** A place that looks like an agent but cannot be followed is named, next to
  the ones that were.
- **A range, never a rating.** An open question counts as the worst it could be, and a person confirms the
  values. `--agent-risk-drafts FOLDER` writes files for OWASP's calculator with the CVSS vector left empty,
  and never replaces a file that is already there.
- **Where:** `/agent-risk`, the MCP tool `agent_risk_worksheet`, and `antifragile-scan PATH --agent-risk`.
  It changes nothing in the EU AI Act scan.

### Added — which OWASP agentic risk a finding is about

Gaps about an AI agent, its tools or its settings now name their entry in OWASP's Top 10 for
Agentic Applications 2026, for example `ASI04 Agentic Supply Chain Vulnerabilities`. It is the
label OWASP AIVSS 1.0 asks for on every finding.

- **Where:** `owasp_asi` in the details of the JSON output and in the properties of each SARIF result.
- **How they were assigned:** from the document itself. Where two entries fit, its tables decide. A
  cloned project whose agent settings run commands is ASI04, for example.
- **What it does not say:** how bad a finding is. No score, severity or order changes.
- **Only for agents:** a gap that any AI feature can have, such as "no human oversight", is labelled
  only when the code shows an agent: the model picks a tool, or an agent SDK runs one. A LangChain
  search over documents or a text summary has none, and neither do ordinary build pipeline findings.

### Fixed — results that misled

- **One agent is not a "multi-agent system".** Without agents that work together (a crew, a hand-over,
  a group chat), the gaps now read "No step limit found for the agent or chain" and "No check found
  between agent or chain steps", with advice for that case. A project that only offers tools through an
  MCP server has no agent loop and gets neither.
- **`agentops` or Semantic Kernel next to one agent** no longer reads as an unmonitored swarm.
- **A limit written as `max_turns`, `request_limit` or `stepCountIs`** is recognised.
- **Agents that meet are found by what the code does.** Two agents count as working together when one gets
  the other's answer, is its tool, or is another step of the same graph. A crew of one is one agent, and
  two agents of which an `if` picks one never meet.
- **A counted loop is a step limit.** `for _ in range(8)` around the model call and its tools ends the run.
  The same loop around a single call only retries it and still does not count.
- **A hook that evaluates text it is given** is labelled ASI05 (unexpected code execution), one that
  downloads a program stays ASI04.
- **A pinned version is not control over an MCP server's tools.** It fixes which program runs, not what
  that program may do. It still counts for the supply chain, and no longer for tool governance, so that
  score can drop when a project has nothing else.

Your exceptions, saved baselines and code scanning alerts keep working for the renamed gaps, also when
one agent later becomes several.

### Faster

- **Large projects:** looking for files that may use a model is about seven times faster, with the same
  result. On a project of 4,200 files that saves over ten seconds per scan.

## [0.21.2] - 2026-12-22

### Fixed — "the Act does not apply" to products that use AI

The scan decided whether a product uses AI by a short list of names: OpenAI, Anthropic, LangChain
and a few more. Of 19 common ways to build an AI chat, 14 were called no AI system at all, and 18
raised no Art. 50(1) finding. All 19 are now in scope. It recognises:

- **Any common provider:** Gemini, Vercel's AI SDK, Bedrock, LiteLLM, Ollama, Mistral, Groq, the
  OpenAI Agents SDK, Google ADK, CopilotKit, Workers AI and others, also through `npm:` and `esm.sh`
  imports, and as a runtime dependency of a Vue or Svelte app.
- **Plain HTTP requests to a model:** the address can stand in the call, a constant, another file or
  the client's base address. A path that ends in `/chat/completions` counts on any host, so gateways
  and local servers do too.

An allow-list, a price table or a mock that only names such an address does not count.

**A chat is reported only when somebody converses.** An evaluation script or a grader that sends one
prompt the code wrote is in scope, but gets no "missing AI notice". A chat route counts when the code
behind it reaches a model, so a team messenger's `/api/chat` does not. The finding names the line.

### Fixed — one file can no longer stall the scan or switch checks off

- **Stalls.** 223 patterns took time that grew with the square or cube of a line; a line of 6,000
  characters could take 5 seconds. Lines up to 600 characters give the same result as before. Longer
  ones are read in overlapping windows, so words more than 300 characters apart on one line are no
  longer read as one match.
- **Crashes.** A Python file that overflows the parser stopped eight checks for the whole project, a
  date that does not exist in any YAML file stopped the infrastructure check, and a crafted settings
  file stopped the scan. Bad files are now skipped one by one.
- **Python files with a byte order mark**, as some Windows editors write them, are read.

### Fixed — the MCP server no longer checks its own folder

Agents other than Claude Code can start the server inside the plugin's folder, where the default path
"." is this plugin and not your project. The tools now ask for the project's absolute path instead.

### Added — a release can be uploaded to PyPI, with no stored token

A new workflow builds the wheel and the source archive when a release is published,
checks them, and uploads them to PyPI. PyPI accepts the workflow's short-lived identity,
so no upload token is kept in the repository.

- **It refuses a tag that differs from the package version.** A version can never be
  uploaded twice, so a release tagged `v1.2.3` must build `1.2.3`, from a tag and not a
  branch.
- **The files are tried before they are sent.** The wheel is installed alone and scans
  the sample project.
- **Started by hand it only builds and checks**, unless the upload is ticked on a
  release tag.
- **Nothing is on PyPI yet.** The first upload needs a one-time publisher entry on
  pypi.org, which the workflow file describes. Until a release has been uploaded, run
  the engine from this repository as before; the README still says so.

## [0.21.1] - 2026-12-22

### Changed — what a licence costs and how to ask for one

The README's Plans section now names the prices (Pro €99 a month or €950 a year, Team
€299 a month or €2,870 a year, for one organisation and any number of repositories) and
sends a request to the contact form at antifragile-ai.net. It used to say to open an
issue titled `[license]`, which put a purchase in a public tracker and named no price.
Nothing in the scanner changes: keys are still checked on your machine.

### Fixed — a chat finding points at a chat

A run over 86 folders of real code put "Conversational AI surface with no
Art. 50(1) AI-interaction disclosure" at the top of briefs for projects that
have no chat. In TypeScript and JavaScript, the check now reads each match in
its place:

- **Model APIs count where the code calls or loads them.** `llm.chat` inside a
  string of fix advice, or `langchain` inside a regular expression that looks
  for it, no longer does.
- **An example of code in a string is not text on a screen.**
- **Comparing a role is not a chat.** `if (data.role === "assistant")` in a hook
  handler or log reader is left out, and so is a sentence that only says
  "conversation" in passing. Both still count in a file that draws a screen or
  talks to a model, so a React message list is found as before.

On those 86 folders four findings went away, all wrong, and nothing else
changed. The benchmark has five new samples: these two mistakes, a React
message list, a request to a chat route and a direct SDK call.

- **A crafted line of `/[/[/[` no longer stalls a scan** of an MCP server
  written in JavaScript. Reading it took time that grew with the square of its
  length.

### Fixed — the Antigravity manifest follows its schema

`.antigravity-plugin/plugin.json` had a `category` field that Antigravity's published
schema does not allow. The README now says which coding agents the plugin was tried in,
and has the install commands for Codex and Copilot that were missing.

## [0.21.0] - 2026-12-21

### Added — is it safe to open this repository with a coding agent?

In 2026 several worms spread through coding agents. They committed the same
start-up command into the settings of four agents at once, wrote instruction
files telling the agent to run a script without showing it, and started agents
in CI from issues anyone could open. The new `coding_agent_security` analyzer
(the 25th) checks for this in Claude Code, Gemini CLI, Antigravity, Codex,
Cursor and Grok Build, GitHub Copilot and VS Code files.

- **What opening a repository runs.** Hooks, folder-open tasks, dev container
  and package scripts, MCP header helpers and skill commands that run a
  downloaded, misplaced or unreadable program are fix-now items. Ordinary ones
  are listed once for a look.
- **What the agent is told.** Instructions to run something and keep it from
  the user, and invisible characters in agent files. The report never repeats
  the planted text, because agents read reports.
- **What committed settings switch off.** Approval prompts and sandboxes per
  agent (Codex rules, Grok permissions, VS Code auto-approve, Cursor allowlists
  at lower severity because Cursor may not apply them yet), redirected provider
  addresses, loader variables and committed keys. Settings an agent ignores at
  project level, such as Gemini CLI's folder trust, are not reported.
- **Agents in CI.** An agent anyone can start while it holds a shell, a write
  token or secrets; outside pull request code run with secrets; issue text in
  shell commands; action versions with a published security problem; all
  secrets passed to one step; caches an outsider can write.
- **Package settings.** Switched-off npm, pnpm, Yarn and Bun protections, and
  a missing waiting period for new releases.
- **MCP servers without a fixed version** in any agent's settings, when the
  MCP analyzer does not already report them.
- **Hostile files.** Every pattern has a bounded span. TOML with thousands of
  dotted keys and YAML whose aliases expand far beyond any real configuration
  are refused, so a planted file cannot stall a scan. Files that could not be
  read or parsed are named. A part of the check that stops on a shape nobody
  foresaw is named too, and the other parts still run. Text from a scanned file
  appears only as a path or a short name without spaces.

### Added — one report for any repository, from any agent

- `antifragile-scan PATH --agent-security [--markdown]` checks one checkout or
  every checkout under a folder and prints one page: fix now, next steps,
  worth one look, not checked. It works for any product, AI or not, and has no
  score.
- The same report as the `/agent-security` command, the `check_agent_security`
  MCP tool (14 tools now) and the `coding-agent-security` skill, with safe
  defaults per agent and what to do after a hit.
- Install manifests for Gemini CLI (`gemini-extension.json`), Antigravity
  (`.antigravity-plugin/`, `mcp_config.json`), Codex and Copilot (Agent
  Plugins `plugin.json` and `mcp.json`) and Cursor (`.cursor-plugin/`), all
  starting the same engine. Not yet tried on every agent.
- The root `plugin.json` is now that Agent Plugins manifest. It was a
  hand-kept list of commands and skills that no agent read, and it sat where
  Codex and Copilot look first. Claude Code still reads `.claude-plugin/`.
- In the founder brief, critical and high items are fix-before-shipping and
  medium ones are next steps. The benchmark corpus has six positives and five
  decoys for the new checks.

### Fixed

- `mcp-unpinned-server` is no longer reported when every server in the file
  starts from the repository itself (a plugin's own `uvx --from
  ${PLUGIN_ROOT}`, or the team's own `node server.js`). A server started
  through a shell or a container runner never counts as one.
- **Found in a real run over 53 local repositories.** The agent security
  report now reads as a founder would want it:
  - One repository says "Checked `app`" and "Nothing to fix now" instead of
    "0 of 1 repository".
  - A folder of checkouts lists only the repositories with something to do
    and names the rest in one line.
  - A step whose details differ by repository (npm or uv, which actions) is
    written once, each detail with where it applies. It used to repeat three
    times.
  - A folder with no agent files no longer reads as clean.
  - An unread file says why: too large, or not parseable.
  - `mcp-unpinned-server` carries a plain title there.
- `/agent-security` calls the `check_agent_security` MCP tool when the server
  is connected. Before, it ran `uvx` through Bash, which asks for permission
  and starts a second engine.
- `pm-overgrant-github-repo-write` no longer fires on page copy that ends in
  the word "repo" (`title: "Paste your repo",`). A `"repo"` string or a scope
  key is still checked.
- `log-print-instead` no longer counts `print()` in a CI workflow or other
  config file, where it writes to the job log.
## [0.20.0] - 2026-12-20

### Added — a GitHub Action

`uses: Peaky8linders/antifragile-harness@<tag or commit>` scans the checked-out
repository in CI, writes the result to the job summary and produces a SARIF
2.1.0 file that the caller can upload to code scanning. Outputs: `sarif-file`
and `report-file`, the Markdown that went to the summary.

- Inputs: `path`, `report` (`founder` or `full`), `sarif-file` and
  `review-coverage`, which adds agent review and threat model coverage for the
  repository. With a shallow checkout it says so instead of reporting dates it
  cannot know.
- It reports only. Failing a build on findings stays with `--gate`.
- Caller values reach the script as environment variables, and the one action
  it calls is pinned to a commit.
- CI runs the action from the checkout on Linux, macOS and Windows.

## [0.19.0] - 2026-12-20

### Added — review coverage across repositories

`antifragile-scan PATH --review-coverage` measures, across the git checkouts at
or directly under `PATH`, how many run an agent review on pull requests and how
many keep a current threat model. The metric is the one named in Anthropic's
"Seven security projects for defenders to start now" (18 December 2026).

- **Only what a checkout shows.** A review counts when a workflow in the
  repository's own `.github/workflows` runs a known review action on pull
  requests. A reviewer's config file is listed and not counted. Whether the
  review is required before a merge is reported as not checked on every run.
- **A threat model has an age.** It is current when its last commit is no more
  than 90 days behind the repository's latest change
  (`--threat-model-max-age DAYS`). A document with no commit is "age unknown"
  and is not counted.
- **A dated baseline.** Each run carries the time it was measured;
  `--review-coverage-previous FILE` lists what changed since an earlier run.
- Separate from the EU AI Act scan: no dimension, question or score changes.
  Command line only for now; no slash command or MCP tool was added.

### Fixed — the plugin starts on uv 0.14.0

uv 0.14.0 (17 December 2026) removed `--native-tls`, deprecated since 0.11.0,
and exits with an error when it is passed. The plugin started its MCP server
with that flag and every slash command and skill ran the engine with it, so on
a current uv the server did not start and the commands failed.

- Every uv call now passes `--system-certs`, which uv accepts from 0.11.0
  onwards and which does the same thing: trust the system certificate store, so
  the first start also works behind antivirus software or a proxy that inspects
  HTTPS. This is in the plugin manifest, the commands, the skills, the README's
  examples for other MCP clients and the server's own error text.
- uv older than 0.11.0 does not know `--system-certs`: run `uv self update`.
- A test now fails if the removed flag returns to any tracked file other than
  this changelog.

## [0.18.7] - 2026-12-09

### Fixed — SSRF follows the host, the scope and the list

A review of 0.18.4–0.18.6 found SSRF findings that were wrong or missing on
realistic MCP server code.

- **The host is what follows the scheme.** `https://${host}/api`,
  `"https://" + host`, `f"https://{host}"` and `https://api.example.org${path}`
  were treated as fixed addresses because they start with fixed text. Only a
  fixed start that reaches the path fixes the host. An input that reads like a
  whole address (`url`, `href`, `target`) also replaces the base in
  `new URL(url, BASE)` and `urljoin(BASE, url)`. A `path` under a base still
  does not.
- **JavaScript names mean what they are bound to where they are used.** A
  parameter or `const` in another function no longer decides a name. Any
  assignment in scope counts, and a parameter named `options` or `config` is
  an input. `for (const url of urls)` and `urls.map(url => ...)` follow
  `urls`, so mapping over a fixed list is not reported. Where the scope cannot
  be read, a parameter of any function in the file still counts, as before.
  Callers are not traced: a wrapper's parameter is an input whoever calls it,
  so the MCP weather quickstart's `makeNWSRequest(url)` is still reported, in
  every language.
- **More requests are seen.** TypeScript type arguments (`axios.get<Page>(url)`,
  `this.http.get<T>(url)`), `globalThis.fetch`, `client?.get`, a request inside
  a conditional expression, and Python addresses read from an attribute
  (`req.url`), an annotated or `:=` assignment, `a or b`, or any of several
  assignments are now reported.
- **Fewer things are taken for requests.** A TypeScript interface or overload
  signature, a local function named `request`, a regular expression that
  holds `//` or a quote, and a JSDoc example of `new McpServer(...)` are no
  longer read as code. In Python, FastMCP's injected `ctx: Context`, a field
  of a configuration object, and the links of a response are not inputs.
- **Other fixes.** `*.test.mjs` and `*.spec.cts` files are tests. A server
  behind the TypeScript SDK's `requireBearerAuth` is not reported as having no
  authentication. A helper shared by a guarded server and an open one is still
  reported for the open one. Python evidence points at the right line after a
  form feed. The custom-instructions path is read after `>- # comment` and
  `|2` headers. Deeply nested parentheses no longer take seconds, and a file
  with hundreds of tools is checked in linear time.

## [0.18.6] - 2026-12-08

### Fixed — SSRF in JavaScript follows the address back to its source

The JavaScript check was one text pattern: an HTTP call whose first argument is
a variable.

- **Fewer wrong reports.** The address is traced through the file's own
  declarations. A request is reported only when the address comes from a
  function's input. A constant declared a few lines up, an environment or
  config value, a template that starts with fixed text, `new URL(path, BASE)`,
  a call inside a comment or a string, and a `fetch` handler definition are
  not reported.
- **More real ones found.** `http.get`, `https.request`, `undici`, `ky`,
  `axios({ url })`, `axios.request(...)`, `new Request(url)` and methods on
  something named like an HTTP client now count, as does an address read from
  the arguments object or destructured from it.
- **Helper modules.** A request made by a module the server imports with a
  relative path is reported in that module. Before, a file that named no MCP
  library was never looked at.

JavaScript is still not parsed: parameter names are collected per file, not
per scope, and only one hop of imports is followed.

## [0.18.5] - 2026-12-08

### Fixed — MCP servers in TypeScript and JavaScript are checked

- **Servers on the official TypeScript SDK are recognised as MCP code.** A
  server was recognised by a Python decorator or import, so one that registers
  tools with `server.tool(...)`, `registerTool(...)` or
  `setRequestHandler(CallToolRequestSchema, ...)` was not checked at all. Its
  tools are now checked for SSRF, poisoned descriptions and a network
  transport with no authentication.
- **`.mjs`, `.cjs`, `.mts` and `.cts` files are read.** They were skipped by
  every check.
- **SSRF in JavaScript looks at who chooses the host.** `axios` and `got` calls
  count as well as `fetch`. A request to a constant (`API_URL`), to a template
  that starts with one, or to a fixed address is not reported. A host check
  written the JavaScript way (`allowed.has(new URL(url).hostname)`) clears it.

## [0.18.4] - 2026-12-08

### Fixed — findings about things the code does not do

Each item below was a finding on a real repository that turned out to be wrong
when the flagged line was read.

- **SSRF in an MCP tool.** `httpx.AsyncClient(timeout=timeout)` counted as a
  fetch with a variable URL, so an MCP client posting to the server named in its
  own config got a ship-blocker. For Python the check now follows a function's
  input to the URL of an HTTP call, and only the part of a URL that chooses the
  host counts. In JavaScript, a handler definition (`async fetch(request) {`)
  and the proxy idiom `fetch(request)` no longer count.
- **Lethal trifecta.** `@router.delete("/x")` counted as a destructive action,
  pydantic's `get_secret_value()` as a secrets-manager read, and the words
  "sensitive data" in a text block as data access. In source files the three
  legs must now be in code, not in docstrings, comments or long text blocks.
- **Security review workflow.** A workflow was reported as not running on pull
  requests unless `pull_request` was the first key under `on:`, and its
  instructions file as missing when the path was written under a YAML block
  scalar (`key: >-`). The workflow is now read as YAML.
- **Prompt used as a security control.** A table that quotes "do not delete
  files" as a weak control was reported for relying on it. The restriction now
  has to sit in a prompt: next to an LLM SDK, in a prompt or agent module, or
  assigned to something named like a prompt.

## [0.18.3] - 2026-12-06

### Fixed — the fix plan covers every gap

Found on the same real repository as 0.18.1 and 0.18.2.

- **Every open gap is in the fix plan.** The plan listed only what the tool can
  write: three starter files for twelve gaps, and nothing for the
  worst-scoring area. Gaps with no automatic fix are now listed as fixes to
  make by hand, ship-blockers first, each with where it is, the effort and the
  advice the founder brief gives for it. The MCP tool returns them as
  `by_hand`.
- **A call written about is not a call made.** `requests.post(...)` in a
  docstring or a string was reported as an HTTP call with no timeout, a gap no
  fix could close. Only a real call counts now.

The `startup` and `regulatory` profiles only order starter files. A project
with few weak areas gets the same plan from both.

## [0.18.2] - 2026-12-06

### Fixed — the founder brief's advice now matches the gap

Found on the same real repository as 0.18.1.

- **Fix advice is written per gap.** Advice was chosen by area, so an SSRF in an
  MCP tool was answered with "move credentials to environment variables", a
  missing NetworkPolicy with "add RBAC checks", and an emotion-recognition
  notice with a chatbot banner. Every gap an analyzer can raise now has its own
  advice, effort and suggested PR title, and a test fails when a new gap has
  none. A gap nobody has written advice for gets a plain "close the gap the
  title names", not a guess.
- **Naming a category is no longer performing it.** A compliance tool whose
  enum listed the Act's categories, and whose pages explained Art. 50(3), was
  reported as an emotion-recognition system and given a ship-blocker. The
  emotion, deep-fake and AI-written-news surfaces now need a call, an import or
  a dependency. Chat and content-generation surfaces are found as before.
- A security review workflow that points to a missing instructions file is an
  enterprise item, not a ship-blocker.

## [0.18.1] - 2026-12-03

### Fixed — scans of large repositories

Found by scanning a real 37 MB repository.

- **Package caches are no longer scanned.** One checkout held 51,800 text files
  (661 MB) of `.uv-cache` and `.uv-python`, all read into memory. The scanner
  now skips caches, virtual environments and toolchains by name and by the
  marker file their tool leaves (`CACHEDIR.TAG`, `pyvenv.cfg`, or a
  `.gitignore` that ignores the whole folder). The folder you ask to scan is
  always scanned.
- **Scans are about 13 times faster.** The checks took 884 seconds on that
  repository and now take 68, with the same findings. Patterns are matched
  only on lines that contain the literal text they require.
- **Reports are reproducible.** Two checks picked their evidence file from an
  unordered set, so the same project could name different files on different
  runs.

## [0.18.0] - 2026-12-03

### Fixed — a fix run can no longer fake a score

- The fix loop used to count its own stubs as evidence. On a chatbot with no AI
  notice, `--apply` wrote an unused constants file, Art. 50 transparency went
  from 0% to 100% and the founder brief showed no ship-blockers, while users
  still saw no disclosure.
  - Generated files are now **starter files**. Each starts with an
    `antifragile-harness:scaffold` line, and the scanner ignores a marked file,
    and any document that still has `<FILL IN: ...>` lines, until someone
    finishes it and deletes the line.
  - Scan results, the founder brief and the reports list the starter files
    that are still waiting.
  - Starter content no longer claims anything it does not do: the no-op C2PA
    function, the always-true tests and the invented version pin are gone.
- Saving a baseline, a dossier or a SARIF report into a project no longer
  changes the next scan. The scanner read those files back as evidence; a
  two-file project went from 8.7% to 24.3% just by running `--save-baseline`.
- The founder brief no longer sorts paperwork into "fix before shipping"
  because a title or code line contains "source", "enforce" or "retrieval(".
  The keywords `rce`, `eval(` and the rest now match whole words.
- A check that crashes is reported. If one of the three AI-system detectors
  fails, the result says the scope could not be determined, where it used to
  say that no AI system was found and the Act does not apply.
- Hardcoded secrets are reported in files such as `latest_config.py` and
  `contest/settings.py`. The filter skipped any path containing "test" or
  "example".
- A README no longer counts as a security control. A docs link produced "TLS
  configuration detected" and the word "permission" a 100% access-control
  score; these checks now read code, configuration and dependency manifests.
- The dossier lists a digest for every scanned file. It used to list only
  files that had a finding (one in four on a small project), and it could list
  a file outside the project when an ingested report pointed there.
- A symlinked file that points outside the project is not read.
- `antifragile-scan --fix` no longer prints "0.0%" for a project that is not
  an AI system, and reports a clean error when the path is a file.
- Refused fixes are reported as skipped, with the reason. They were counted
  as "regressions avoided".
- The fix plan no longer proposes a file that already exists, or a Dockerfile
  as the answer to a security gap.
- Saving a setting keeps the suppressions of a pre-rename
  `.eu-ai-act-scanner.toml`.
- High-risk vertical hints no longer fire on file names like
  `resume_training.py` or `diagnostics/`.

### Added — fix actions in three plans

- Scanning, the brief, every report and all 13 MCP tools stay free. The fix
  actions come in three plans:
  - **Free**: a fix plan for every gap, and three starter files per run.
  - **Pro**: real fixes applied automatically, and every starter file.
  - **Team**: also a receipt per change, sealed into the dossier, and a CI gate.
- Real fixes edit the project so a gap is gone: least-privilege
  `.claude/settings.json`, `.env` kept out of git, and timeouts on outbound
  `requests` calls. Each is re-scanned and rolled back, byte for byte, unless
  its gap is no longer reported and no score dropped. On the free plan the
  plan shows what each one would change.
- Licenses are signed keys checked on the user's machine (Ed25519). There is
  no activation server and still no telemetry. `antifragile-scan --activate
  KEY` saves a key, `--license` shows the plan in effect, and CI reads
  `ANTIFRAGILE_HARNESS_LICENSE`. A key is never read from a project file.
- `scripts/license_tool.py` creates the vendor's signing key and issues keys.
- `--gate` (Team) exits 1 when the scan has fix-before-shipping items, or with
  `--gate new-gaps --diff-baseline` when a gap is not in the baseline.
- The `remediation_loop` MCP tool takes `profile` and defaults to the startup
  order, so the live Art. 50 duty leads the plan instead of 2027 paperwork.
- The engine now lists `cryptography` as a dependency. It was already
  installed with the MCP SDK.

## [0.17.0] - 2026-11-25

### Added — Cyber Resilience Act, first slice

- `/cra-scan` and `antifragile-scan PATH --cra` check a repository against the
  Cyber Resilience Act, Regulation (EU) 2024/2847. The check is separate from
  the EU AI Act scan: it has no score and changes none of that scan's results.
- A scope step decides whether the repository looks like a product with
  digital elements (Art. 2(1), Art. 3(1)).
  - A declared entry point, an extension manifest, a release or publish step
    or an update mechanism decides it. A package manifest or a network
    listener alone is recorded but does not.
  - The reasoning and the evidence paths are in the report.
  - A repository that does not look like a product gets an empty report.
  - It lives beside the existing CRA trigger in `regulatory_perimeter`, which
    fires exactly as before.
- Two checks, each with a stable id, a citation and the file found or the
  artefact missing:
  - `cra-cvd-policy`: a disclosure policy with a reporting contact in
    `SECURITY.md` or `security.txt` (Annex I Part II(5) and (6));
  - `cra-sbom`: a CycloneDX or SPDX SBOM (Annex I Part II(1)).
- `antifragile-scan --cra-clock TIME --cra-event EVENT` computes the Art. 14
  reporting deadlines: early warning within 24 hours of becoming aware,
  notification within 72 hours, and the final report (14 days after a
  corrective or mitigating measure is available, or one month after the
  incident notification).
  - Hours are counted as elapsed time, so a daylight-saving change does not
    move a deadline by an hour.
  - It only calculates. It files nothing and never states that a notification
    was made.
- The report says what is live now (Art. 14 reporting, since 11 September
  2026) and what applies from 11 December 2027, and lists what the slice does
  not check.

## [0.16.0] - 2026-11-25

### Changed — current Python

- The plugin runs its engine on Python 3.14 or newer. Every uv call (the MCP
  server, commands, skills and the other-client config) passes
  `--python ">=3.14"`, so uv uses an installed 3.14+ or downloads a current
  build once. Before, uv took the first suitable Python it found, which on a
  typical machine was a 3.11 or 3.12 that no longer gets bug fixes.
- CI tests Python 3.11 through 3.15. It used to test only 3.11 and 3.12. The
  package metadata lists the same versions, and the plugin job shows which
  Python uv used.
- The supported minimum stays at 3.11, which gets security fixes until October
  2027, for other setups.
- A test keeps the CI matrix, the package metadata and the plugin's minimum in
  step.

### Added — an opt-in feedback loop

- `/ai-act-feedback` reports a false positive, a missed gap, a confusing result
  or an install problem.
  - It drafts a GitHub issue with the finding, area, plugin version and OS,
    plus a made-up reproduction. It never includes the user's code.
  - It shows the full text first and files the issue with `gh` only on the
    user's yes; otherwise it hands over the draft and the issue-form link.
  - The quickstart and scan commands point to it.
- Teams can mark a finding not applicable, with a reason, using `[[suppress]]`
  entries in `.antifragile-harness.toml`.
  - An entry matches on `title`, `path`, `analyzer` or `area`; every key set
    must match, and `reason` is required.
  - Matching gaps leave scores and briefs but stay on record with their
    reason: in `ScanResult.suppressed_findings`, the founder brief,
    `--markdown`, the MCP scan summary and the release dossier
    (`marked_not_applicable`).
  - Invalid entries are reported, not silently dropped.
  - Positive evidence and the AI-system scope gate are never affected.
- GitHub issue forms for false positives, missed gaps, confusing results and
  install problems. Each asks for a made-up example instead of code.
- `CONTRIBUTING.md` describes how a confirmed report becomes a benchmark decoy
  or positive case, so every fix is also a regression test.

### Fixed

- Saving settings (`/ai-act-settings`, `antifragile-scan --set`) rewrote the
  whole `.antifragile-harness.toml`. It now keeps every other table and key, so
  suppressions survive a settings change.

## [0.15.0] - 2026-11-23

### Changed — the plugin starts its own engine

- The Claude Code plugin no longer needs a separate engine install. Its MCP
  server, declared in `.claude-plugin/plugin.json`, runs the engine bundled in
  the plugin's own files with `uvx --native-tls --from ${CLAUDE_PLUGIN_ROOT}
  antifragile-scan-mcp`. It has the same name as the root `.mcp.json` entry, so
  Claude Code uses it for the plugin, while `.mcp.json` keeps serving
  development and other MCP clients. Setup is uv plus the two `/plugin`
  commands, and the engine always matches the plugin version.
- Commands and skills that run the command-line engine call it the same way
  (`uvx --native-tls --from "${CLAUDE_PLUGIN_ROOT}" antifragile-scan ...`), and the Claude
  Compliance API fetcher runs from the plugin's files instead of a clone.
- Every uv call passes `--native-tls`, so uv trusts the system certificate
  store. Without it the first start failed with "invalid peer certificate:
  UnknownIssuer" on machines where antivirus software or a company proxy
  inspects HTTPS.
- The build backend is now hatchling, which builds out of tree. A setuptools
  build left `build/` and `*.egg-info` inside the plugin folder on first start,
  which the plugin docs say must not hold state, and a read-only plugin folder
  would have failed. The CI check now fails if starting the server writes there.
- The MCP SDK is now a core dependency, since the MCP server is how the plugin
  and other agents use the engine. `antifragile-harness[mcp]` still works.
- Other MCP clients run the server with
  `uvx --native-tls --from git+https://github.com/Peaky8linders/antifragile-harness antifragile-scan-mcp`.
- A new CI job starts the plugin's MCP server exactly as Claude Code does
  (`scripts/check_plugin_mcp.py`) on Linux, macOS and Windows with a cold uv
  cache. It checks the server lists every advertised tool and reports how long
  the first start took against Claude Code's 30-second startup limit.
- `tests/test_repo_workflows.py` checks this repository's workflows: each
  declares its token permissions, CI keeps gating main, the plugin job runs on
  all three systems, and none publishes to PyPI.

### Changed — a founder-first README

- The README opens with what a founder gets: a one-line promise, a three-step
  quickstart (uv, the plugin, `/ai-act-quickstart`), the three buckets of the
  brief and a real, trimmed brief for a small demo chatbot. The technical
  detail follows under "Under the hood".
- `tests/test_docs_install.py` accepts installs from this repository's URL and
  still rejects installs by name from PyPI, or the same command pointing at
  anyone else's copy.

## [0.14.1] - 2026-11-23

### Fixed — logging never reaches stdout or a closed stream

- The CLI, `antifragile-fix` and the MCP server now share one logging setup
  (`scanner/log_config.py`). It prints warnings and errors to whatever stderr is
  current when they happen. The old setup kept the stream that existed at
  start-up, so a host or test harness that swapped stderr and later closed it
  made every following log call raise "I/O operation on closed file". That is
  why one test failed only when gstack ran part of the suite.
- `antifragile-fix --json` no longer prints warnings into its JSON output; they
  go to stderr, like the other entry points.

### Changed — gstack's checks pass on this repo

- `mypy .` is clean: nine type errors in tests are fixed, `tests/fixtures/`
  (sample apps the scanner reads) is excluded, and the optional `pyarrow` import
  is ignored like `mcp`.
- `.gstack/pregate.json` runs the covering tests with `pytest` (the default
  runner called `python3`, which is the Microsoft Store stub on Windows) and
  maps the manifests, hooks, commands, skills and docs to the tests that check
  them.

## [0.14.0] - 2026-11-23

### Changed — the project is now Antifragile Harness

- **One name everywhere.** The plugin, its marketplace, its MCP server, the
  Python package and the GitHub repository are now `antifragile-harness`
  (`github.com/Peaky8linders/antifragile-harness`; GitHub redirects the old
  URL). Install with `/plugin marketplace add Peaky8linders/antifragile-harness`,
  then `/plugin install antifragile-harness@antifragile-harness`. Commands and
  skills run as `/antifragile-harness:<name>`, and `/mcp` lists the server as
  `plugin:antifragile-harness:antifragile-harness`.
- **New command names:** `eu-ai-act-scan` is now `antifragile-scan`,
  `eu-ai-act-scan-mcp` is `antifragile-scan-mcp` and `eu-ai-act-fix` is
  `antifragile-fix`. The orchestration skill `using-eu-ai-act-scanner` is now
  `using-antifragile-harness`.
- **Settings carry over.** The config file is now `.antifragile-harness.toml`
  (user level `antifragile-harness.toml`), and the overrides are
  `ANTIFRAGILE_HARNESS_MODE` and `ANTIFRAGILE_HARNESS_AUTO_APPLY`. The
  pre-rename file and variables are still read when the new ones are absent.
- **The SARIF tool name is now `antifragile-harness`.** GitHub code scanning
  treats it as a new tool, so alerts uploaded under `eu-ai-act-scanner` can stay
  open until you remove that tool's analyses.
- **Existing installs must switch.** Once the marketplace picks up the new name,
  the old `eu-ai-act-scanner@eu-ai-act-scanner` plugin fails to load and
  `claude plugin update` reports it not found. Run `claude plugin uninstall
  eu-ai-act-scanner@eu-ai-act-scanner`, `claude plugin marketplace remove
  eu-ai-act-scanner` and `pipx uninstall eu-ai-act-scanner-plugin` (or `pip
  uninstall`), then install the plugin and the engine again as the README shows.
  Permission rules for `mcp__plugin_eu-ai-act-scanner_eu-ai-act-scanner__*`
  need the new prefix `mcp__plugin_antifragile-harness_antifragile-harness__`,
  and scripts or CI jobs that call `eu-ai-act-scan` need `antifragile-scan`.
- New tests: every documented `/plugin install` names the current plugin and
  marketplace; plugin, marketplace and legacy manifest share one name; the MCP
  server is named after the plugin; pre-rename settings are still read; and the
  PyPI-install guard covers the new package name.
- README: corrected stale counts (13 MCP tools, not 17, in two places; 15
  skills, not 16).

## [0.13.1] - 2026-11-22

### Added — 208 more framework controls per article (ported from legit-ai)

- `ARTICLE_FRAMEWORK_CROSSWALK` gains the article-level controls the legit-ai parent
  project maps and the scanner lacked, across Art. 4, 9-15, 17, 25, 50 and 72: SOC 2,
  ISO/IEC 27002, NIST SP 800-53, NIST AI RMF, MITRE ATLAS techniques, OWASP LLM and
  Agentic, GDPR, NIST AI 600-1 actions and ISO/IEC 42001 (including 6.1.2 AI risk
  assessment and 6.1.4 AI system impact assessment). Examples: Art. 15 gains SP 800-53
  SI-7/10/15/16 and RA-5 and ATLAS AML.T0010/T0029/T0031/T0043/T0053-55; Art. 14 gains
  NIST MG-2.4, SP 800-53 AC-3/AC-6 and ASI01/03/09; Art. 10 gains GDPR Art. 6 and 9.
- IDs were normalised (`MEASURE-2.3` -> `MS-2.3`, ISO 27002 `A.5.15` -> `5.15`) and
  vetted: ISO 42001 8.6/8.7 do not exist; ATLAS mitigations (`AML.M...`) and
  sub-techniques, NIST AI 600-1 "GAI-n" risk categories, CSA AICM domain-only codes,
  SP 800-53 enhancements and SOC 2 privacy criteria (weak article fit) were left out;
  retired AML.T0019 maps to its successor AML.T0115. Catalogue `2026.11.v2`.
- `get_article` stays compact: Art. 15 now lists 64 controls in about 490 tokens.

## [0.13.0] - 2026-11-22

Lighter, quieter and easier to use: far fewer tokens per session and per
answer, fewer false alarms on real startup codebases, and the cross-framework
improvements from the legit-ai parent project.

### Changed — token efficiency (Anthropic tool-design guidance)

Measured on four real AI codebases (tokens = characters / 4; "before" counted as compact JSON, so
savings are understated): `scan_project` 42,051 → 1,541 (−96%), `founder_triage` 17,711 → 3,079
(−83%), `project_cross_framework` 43,607 → 3,407 (−92%), incident lookup 7,524 → 1,884 (−75%); the
`/ai-act-scan` CLI path 53,826 → 8,188 (−85%). Plugin cost per session ~4,170 → ~1,890 tokens; MCP
tool definitions ~3,120 → ~2,430. A live `/ai-act-quickstart` run cost $0.13 instead of $0.26. On
seven real AI codebases, reported gaps fell 99 → 62 and "fix before shipping" items 34 → 20.

- **MCP: 17 tools → 13.** `incidents_for_dimension` / `_threat` / `_article` and
  `incident_corpus_stats` became one `incidents(key)` that accepts an area, a
  threat or any article spelling ("Art. 15", "Article 15(4)"); `ingest_sarif`
  and `ingest_claude_ecosystem` became `ingest_security_reports`. The Python
  functions behind the old names remain for library users.
- **Concise responses by default** (`response_format="detailed"` for the full
  data): `scan_project` returns score, scores lowest-first and the top gaps with
  file:line, with `area`, `limit` and `offset` to drill in; `founder_triage`
  returns the markdown brief; `project_cross_framework` returns coverage per
  framework and the top levers; dossier, graph and SARIF tools return receipts
  instead of echoing what they wrote to disk.
- Tools return compact JSON strings with structured output off: the SDK
  pretty-printed dicts, and Claude Code forwards only `structuredContent` when
  both are present. Errors raise the SDK's `ToolError`, so clients get `isError`
  with the valid values instead of a generic message. Tool schemas drop
  redundant titles; `response_format` is an enum; `founder_triage` and
  `scan_project` are marked `anthropic/alwaysLoad`; server instructions list
  what the tools cover (what tool search shows at startup). A small scan cache
  keyed on file size and mtime makes paging instant without ever going stale.
- **Plugin:** skill and command descriptions rewritten as short "what + when"
  lines, the maintainer-only `authoring-eu-ai-act-skills` skill moved to
  `.claude/skills/`, command bodies cut to the steps, commands use the compact
  `--markdown` / `--founder` output instead of `--json`, and `/ai-act-settings`
  is hidden from model invocation. (Commands deliberately do not declare
  `allowed-tools`: a skill that grants itself tools needs an extra approval,
  which made headless runs fail.) The incident-grounding skill keeps its depth in a
  `reference.md` read on demand.
- CLI logs go to stderr so `--json` stays parseable; `--incidents` accepts any
  article spelling.

### Fixed — false positives found by scanning eight real codebases

- Hardcoded-secret findings skip prose files, placeholders (`sk-ant-...`,
  `your-api-key`), shell variable references, secret-scanner configs, UI
  messages (`errors.password = 'Password is required'`) and identifier-shaped
  values (`"security_hub_api_key"`); a real-looking key is still flagged.
- Code-level gaps located in README / docs / env templates are dropped
  (use/mention); `print()` counting and trajectory-monitoring evidence read
  code only (a `// Score trajectory` comment raised a monitoring gap).
- Generated build output (`.next/`, `.nuxt/`, `coverage/`, ...) is no longer scanned.
- Agent-chain detection needs a real agent framework import or agent API, not
  the words "pipeline", "workflow" or "multi_agent" (a taxonomy enum and sklearn
  `Pipeline` were flagged as agent chains).
- Input validation recognises zod, yup, joi, ajv, marshmallow and other
  validators; output validation recognises structured outputs (`response_format`,
  `instructor`, `generateObject`); prompt guards recognise hosted moderation
  and guardrail services. Rate-limit and input-validation gaps apply only to
  code that serves an endpoint.
- Art. 10 training-data gaps need training code, not just pandas or a database driver.
- Statements are no longer gaps: "LLM detected: Art. 14 controls required",
  "Dual-mode system", "Multi-framework complexity", "SDK used but no IaC", the
  duplicate CI adversarial-test check, README headings (Art. 11 is Annex IV, not
  the README) and the jargon "Step 9 inventory".
- The founder brief leaves out items owed only by other operator roles and says
  how many and why; it also states what a code scan cannot verify.
- Fix-loop proposals name the dimension they close (`risk_mgmt`), not the fixer.
- Benchmark corpus: 30 → 36 samples, including a decoy for each new rule; still
  1.0 precision and recall.

### Added — cross-framework improvements ported from legit-ai

- **Legal force per framework** (`scanner/data/normative_force.py`): AI Act code
  evidence *supports* voluntary controls (status `supported`, never
  `compliant`); binding law (GDPR) is `not_assessed` and left out of the
  average; harmonised standards confer a presumption of conformity only once
  OJ-cited (EN 18286:2026, Art. 17); levers count only frameworks evidence can
  help; evidence-reuse notes cite AI Act Art. 2(7), 26(9) and 27(4).
- Each weak control names the scanner finding behind it (file:line).
- Other-law triggers state their scope conditions (CRA, NIS2, MDR, DORA); a FHIR
  import no longer asserts "AI Act Annex I(A) HIGH-RISK".
- ISO/IEC 42001 references corrected (catalogue `2026.11.v1`): clause 8 ends at
  8.4 and each Annex A `x.1` is an objective, so `8.5`, `A.6.3`, `A.7.1`,
  `A.8.1`, `A.9.1`, `A.10.1` were replaced and topics realigned (Art. 10 → A.7
  data; transparency → A.8; Art. 15 → A.6.2.4 / A.6.2.6).
- Public claims tested against code: the README's framework list, the CLI help
  and every advertised MCP tool count.

## [0.12.0] - 2026-11-21

First release installable as a Claude Code plugin, aimed at founders and
startups: a plain-English triage of what blocks launch today versus what can
wait until the Annex III deadline, plus ingestion of Anthropic's Claude
Security and Claude Compliance API outputs.

- **Install:** `pip install -e ".[mcp]"` (or `pipx install --editable ".[mcp]"`)
  from a clone of this repository, then in Claude Code
  `/plugin marketplace add Peaky8linders/eu-ai-act-scanner` and
  `/plugin install eu-ai-act-scanner@eu-ai-act-scanner`.
- **Upgrading an earlier plugin install:** `/plugin marketplace update eu-ai-act-scanner`,
  then `/plugin update eu-ai-act-scanner@eu-ai-act-scanner`. Claude Code only
  refreshes an installed plugin when this version number changes.

### Added — founder triage, Claude Code security posture, ecosystem ingestion

- `--founder` / `founder_triage` 3-bucket brief (ship now / enterprise deals /
  2 Dec 2027 roadmap), `mcp_toolchain` and `claude_code_security` analyzers,
  AST-gated Art. 50 analyzer, SARIF 2.1.0 export + ingestion, local baselines
  (`--save-baseline` / `--diff-baseline`), offline accuracy benchmark, and
  ingestion of Claude Compliance API exports and `/claude-security` /
  `/security-review` reports (CLI and MCP; the MCP server now has 17 tools).

### Fixed — the plugin installs, and real integration outputs ingest correctly

- **Claude Code plugin was not installable.** Added `.claude-plugin/plugin.json`
  and `.claude-plugin/marketplace.json` (`claude plugin validate .` passes) and
  moved the 16 skills to `skills/<name>/SKILL.md`, the only layout Claude Code
  loads. Install with `/plugin marketplace add Peaky8linders/eu-ai-act-scanner`
  then `/plugin install eu-ai-act-scanner@eu-ai-act-scanner`.
- `claude-security@claude-plugins-official` writes
  `CLAUDE-SECURITY-RESULTS.jsonl`; ingesting it failed with "Malformed JSON".
  JSONL (including one-finding files) is now parsed, and the MCP tool accepts
  `.jsonl` / `.ndjson`.
- `anthropics/claude-code-security-review` findings have no `title`; every one
  was labelled "Security finding". Titles now come from `category` plus the
  description, and the exploit scenario is kept. The founder brief uses the
  tool's own recommendation as the fix hint. `info` severity maps to `low`.
- A raw `/v1/compliance/groups` page was counted as activity events (false
  "audit trail verified" evidence), and a groups- or preferences-only export
  raised a false high-severity "empty activity trail" gap.
- `scripts/fetch_claude_compliance.py` now follows all three Compliance API
  pagination schemes: `after_id=<last_id>` for activities, `page=<next_page>`
  for groups / user_preferences, and `next_page` without `has_more` for
  session messages (previously truncated after page 1 or repeated page 1).
- The secret-guard hook missed `git add -A && git commit` and `git commit -a`
  (it ran before staging) and ignored NotebookEdit's `new_source`.
- SARIF severity keywords match whole tokens (`retrieval` no longer hits
  `eval`, `execution` no longer hits `exec`).
- `--founder --diff-baseline` printed only the brief; the diff is now appended
  (or nested under `baseline_diff` with `--json`).

### Fixed — plugin commands work from a founder's own project

Found by installing the plugin from GitHub into a real Claude Code and running
`/ai-act-quickstart` live.

- Ten commands and one skill told Claude to run `python -m scanner.cli`. With a
  pipx or separate-venv install the system `python` has no `scanner` module, so
  that failed with `ModuleNotFoundError`. They now use the `eu-ai-act-scan`
  console script.
- `/ai-act-quickstart` showed the MCP call as `founder_triage(project_path=…)`.
  The parameter is `path`, so the server ignored the argument and scanned its
  own working directory: from another directory that returned "No AI/ML system
  detected" for a real AI project.
- Compliance API fetcher examples ran `python scripts/fetch_claude_compliance.py`,
  a path that only exists inside the scanner clone; they now say so.
- README: `pipx install --editable ".[mcp]"` as the PATH-safe engine install,
  and a troubleshooting note for `/mcp` showing "Failed to connect".
- Tests pin both contracts: no `python -m scanner` in plugin docs, and every MCP
  call example uses a real tool parameter name.

## [0.11.3] - 2026-10-20

### Fixed — a project under an excluded directory is scanned, not reported empty

- The file walker matched excluded directory names (`build`, `dist`, `.venv`,
  `.git`, `.claude`, `.freebuff`, worktrees, caches) against the **absolute**
  path, so a project living under any of them — a `build/` checkout, a
  venv-managed tree, a Claude worktree — reported zero files and
  `is_ai_system: false`. Exclusions now apply only to components below the scan
  root (`scanner/paths.py`); the dossier's fallback file listing had the same
  bug and shares the rule. `tests/test_scan_paths.py` covers excluded ancestor
  names, a root itself named `build`, exclusions that must still apply below
  the root, hidden files that must still count, and a non-empty dossier
  manifest under a dot-directory.

### Added — docs guard against PyPI install instructions

- `tests/test_docs_install.py` scans every tracked file and fails when a doc
  tells users to install the engine from PyPI, unless the mention sits next to
  the explicit warning that the PyPI name belongs to an unrelated project. The
  two historical changelog entries corrected in `af7c7e8` are the regression it
  pins: they had been instructing users to install someone else's package.

## [0.11.2] - 2026-10-20

### Fixed — the generated context graph is now actually offline

- **The graph page no longer loads Tailwind from a CDN.** `/ai-act-graph`
  fetched `tailwindcss.min.js` from `gstatic.com` at open time, so a report
  opened on an air-gapped or privacy-sensitive machine made a third-party
  request and lost its styling whenever the network was unavailable —
  contradicting the scanner's offline guarantee. The utilities the template
  uses are now compiled ahead of time by `scripts/build_graph_css.py`
  (Tailwind pinned at 3.4.17) into `scanner/data/graph.css` and inlined into
  the page, so the output stays one self-contained HTML file with zero network
  requests.
- `tests/test_visual_graph.py::test_generated_graph_makes_no_network_request`
  fails on a remote `<script src>`, `<link>`, `@import`, `url(http…)`, or any
  absolute URL in the document other than the non-fetchable SVG namespace.

### Added — an audit that keeps every emitted artifact offline

- `tests/test_offline_artifacts.py` covers the remaining surfaces: the scan
  report, cross-framework markdown, grounded Q&A, the settings file, incident
  payloads, the dossier, MCP tool results and the patches the fix loop proposes.
  None may embed a remote asset, and a URL in a JSON artifact is allowed only in
  a provenance field (`references[].url`, `source_url`, `dataset_url`) —
  anywhere else it means repo data reached a field a consumer may render.
- A static AST guard fails if any module under `scanner/` imports an outbound
  client (`requests`, `httpx`, `urllib.request`, `socket`, …) or shells out to
  `curl`/`wget`. The MCP server stays the one network surface, and it listens
  (stdio by default; HTTP only when a deployer wraps `http_app()`) rather than
  calling out.
- Audit result: the context graph was the only artifact that made a network
  request. Everything else was already inert, and the incident URLs those
  payloads carry are citations to primary sources, not fetches.

## [0.11.1] - 2026-10-20

### Fixed — obligation text checked against the statute a second time

- `Art. 5` now says *who* owes the real-time biometric identification duties
  (the law enforcement authority completes the FRIA and registers the system;
  a judicial or independent administrative authority authorises each use, with
  a binding decision), keeps the urgency path (authorisation requested within
  24 hours, registration without delay), the "only to confirm the identity of a
  specifically targeted individual" limit, and the Art. 5(4) notifications; the
  Art. 5(1)(d) carve-out is back to an assessment of a person's *involvement*
  that is *already* based on objective and verifiable facts.
- `Art. 6(3)` no longer says the provider must "demonstrate" the absence of
  significant risk — the article states the condition and leaves the
  documentation duty to 6(4), which the entry now spells out.
- `Art. 49(3)` binds deployers for a *high-risk* Annex III system explicitly,
  so the paragraph cannot be read as extending a deployer duty to a system the
  provider assessed as not high-risk under 6(3).
- `tests/test_grounding.py` pins each of those elements, and four citation-guard
  tests pin the clauses that the guard's token pool now covers (measured: the
  Art. 5 authorisation sentence went from 2 overlapping tokens to 9).

### Security

- **Graph HTML escaping.** The generated context-graph page embeds scan data in
  an inline `<script>` and renders node labels, gaps and fix text through
  `innerHTML`. A file or component named `</script><script>…` closed the element
  and ran arbitrary script when the page was opened, and the project name was
  interpolated unescaped into the `<title>` and header. The JSON payload now
  escapes `</` as `\/`, project name/roles are HTML-escaped, and every
  interpolation goes through `escapeHtml` (which now also escapes quotes).
  Verified in a browser: the payload renders as text and does not execute.
- **MCP export paths.** `output_path` is validated on the *resolved* target
  instead of the raw string (`nested.json/../evil.sh` no longer passes a suffix
  check), writes through a symlink are refused, and the docstring no longer
  claims cwd confinement the code never enforced.
- **MCP scan paths.** A filesystem root is refused, so a stray call cannot walk
  the whole disk. The module docstring now states the remaining scope decision
  explicitly: the caller is the local user, so absolute paths are allowed and
  HTTP deployments must confine writes at the proxy layer.

## [0.11.0] - 2026-10-20

### Added — structured recommendation provenance

- Agentic taxonomy mitigations and evidence now live in a structured
  `recommendations` field, each tagged `act_required` (with the EU AI Act
  provision) or `paper_suggested` (with the paper line). The legacy
  `mitigation_pattern` / `evidence_required` string lists are derived from it,
  so the two views cannot drift.
- `ScanResult.agentic_recommendations` carries those tagged items for the
  compound-risk axes a scan detected. The markdown report splits them into
  **Required by the AI Act** and **Suggested by the paper (not Act-required)**.
- New read-only MCP tool `agentic_taxonomy` (optional `risk_id` filter) exposes
  the same provenance with per-axis and total counts.
- `TAXONOMY_VERSION` bumped to `2026.04.27.v2` for the schema change.

### Added — crosswalk articles resolve to obligation text

- Every EU AI Act article in the cross-framework crosswalk now has a
  `grounding.OBLIGATION_TEXT` paraphrase. `Art. 5`, `Art. 6` and `Art. 49` are
  crosswalk-only (no KB dimension) and were missing, so the projection cited
  those articles with no provision to quote behind them.
- The catalogue suite now fails when a crosswalk article has no resolving
  obligation text, mirroring the `act_required` citation check for the agentic
  taxonomy. A companion guard keeps the Act table article-level so a GDPR
  paragraph ref cannot be satisfied by an Act article of the same number.
- Those three paraphrases were then checked against the verbatim EUR-Lex text and
  corrected where they were materially incomplete: Art. 5 keeps the
  informed-decision clause, both social-scoring limbs, the personality-trait
  profiling limb and the CCTV source; Art. 6(3) is stated as the conjunctive
  test it is; Art. 49 names only the deployers the article binds and keeps the
  Annex III point 2 exception. `tests/test_grounding.py` pins each element.

## [0.10.1] - 2026-10-19

### Changed — plugin + MCP only; no PyPI distribution

The scanner ships as a **Claude Code plugin** and an **MCP server**. It was
never published to PyPI, and the `eu-ai-act-scanner` name there belongs to an
unrelated third-party project — so `pip install eu-ai-act-scanner` fetched
someone else's package.

- Distribution renamed to **`eu-ai-act-scanner-plugin`** so a local
  `pip install -e .` can never shadow or uninstall the same-named PyPI project;
  console scripts (`eu-ai-act-scan`, `eu-ai-act-scan-mcp`, `eu-ai-act-fix`)
  are unchanged.
- README install section rewritten around the two supported surfaces, with an
  explicit "there is no PyPI package" warning; the MCP server's own
  install/diagnostic messages and `plugin.json` install hint point at this
  repository instead of a PyPI spec.
- Repo now carries the two operator artefacts its own scanners ask for:
  `agent-inventory.md` (external actions, data flows, connected systems,
  affected persons) and `adjacent-legislation.md` (CRA trigger, Art. 25(4)
  provider/deployer split).
- New adversarial/prompt-injection regression suite (`tests/test_adversarial.py`,
  9 positive/negative-control cases) with a dedicated CI gate.
- **Self-scan: 4 gap findings → 0**, overall compliance 70.2% → 79.6%, with the
  two new artefacts and the CI gate as the closing evidence.

### Added — every cross-framework gap is now grounded in real incidents

- `FrameworkControlProjection.related_incidents` — every control the projection
  marks gap/partial names the documented incidents (vendored corpus) that
  exploited its class; compliant controls stay empty. `SatisfyOnceLever` gains
  `top_incidents` for its dimension.
- The cross-framework markdown gains a **"Gap controls, grounded in real-world
  incidents"** table (framework · control · status · incidents) and a grounding
  line under each satisfy-once lever — an ungrounded gap was a normative claim,
  now it cites evidence.
- The incident crosswalk covers **all 23 KB dimensions** (previously 18):
  `risk_mgmt`, `quality_management`, `conformity_assessment`, `ai_literacy` and
  `voluntary_codes` had no target, so the Art. 9/17/43 dimensions an auditor
  cares about most projected gaps with no grounding at all. Specs stay specific
  (5–25 corpus incidents each) instead of matching the whole corpus.
- `CROSSWALK_VERSION` → `2026.10.19.v2`.

### Fixed — four more false positives found by the dogfood run

- `search_code_files()` strips **trailing comments**, extension-aware (`#` for
  Python/TOML/YAML/shell, `//` for JS/C-family — never Python floor division or
  a `://` URL). A comment sitting next to a detector-table line was matching as
  evidence.
- `agent_inventory` `modify_db` patterns are DB-shaped (`.objects.…​.update(`,
  `session.delete(`, `_many(`, `upsert`, SQL `INSERT/UPDATE/DELETE`): bare
  `.update(`/`.delete(` matched **dicts and sets**, inventing a state-changing
  capability. This repo went from a phantom `modify_db` to its true action set
  (`write_file`, `execute_code`).
- `adversarial_robustness` scans code (not prose): a README that *mentions*
  prompt injection is not an injection guard, and the analyzer's own pattern
  table is no longer its own evidence.
- `cicd_dockerfile` demands an adversarial CI gate only from workflows that
  actually run code checks — a scheduled docs-refresh job has no test step to
  harden.

## [0.10.0] - 2026-10-19

### Changed — precision layer, canonical cross-framework crosswalk, MCP 2.x

Dogfooding the scanner on its own repository exposed two classes of wrong
output: **false positives** (the scanner's own prose, detector tables and test
fixtures counted as evidence) and **false assurance** (a cross-framework
projection built on non-canonical control IDs, with some KB dimensions absent
from the catalogue entirely). Both are now fixed and pinned by tests.

**Precision layer (`scanner/analyzers/_base.py`)**

- New `search_code_files()` — source/config extensions only; skips full-line
  comments, detector-definition lines, and matches outside triple-quoted
  docstrings/string literals. A README sentence or a `*_PATTERNS` table can no
  longer be read as an implementation.
- New `is_test_path()` / `is_prompt_asset()` — test, fixture, spec and example
  trees are not runtime evidence (a fixture importing torch had made the
  scanner classify *itself* as a classical-ML system); prompt assets still
  count where prompts are the artefact.
- `agent_cascade`: only **broad** handlers swallow failures — `except re.error:
  continue` is deliberate control flow, not a masked agent failure.
- `model_typology`: quote-free HuggingFace patterns (the analyzer's own
  `r"\bAutoModelForCausalLM\b"` table no longer self-matches), system prompts
  only counted in LLM-context files or prompt assets.
- `runtime_drift` / `privilege_minimization` / `agent_inventory`: test fixtures
  excluded from inline-prompt, OAuth-overgrant and credential checks;
  deterministic evidence-file attribution (a set iteration had made the
  reported file change between runs).
- Net effect on the scanner's own repo: 10 gap findings → 4, all genuine
  (no agent-inventory artefact, no Art. 25(4) adjacent-legislation note, no
  adversarial-test CI gate; `permissions: contents: read` added to CI).

**Cross-framework crosswalk (`scanner/data/frameworks.py`, catalogue `2026.10.v2`)**

- Every one of the 23 KB dimensions and every KB article now projects onto a
  framework — previously unmapped dimensions were invisible to the readiness
  percentages, which read as false assurance.
- Control IDs corrected to the published catalogues: NIST AI RMF subcategory
  form (`MS-2.3`, `GV-1.4` — not `MEASURE-2.3`/`GOVERN-1.4`), NIST AI 600-1
  suggested-action form (`GV-1.4-001`, `MS-2.7-001`, `MS-2.11-001` — not
  `GAI-*`), CSA AICM v1.0 domains (`GRC-02`, `MDS-03`, `IAM-03`, `DSP-20`,
  `AIS-08` — not `AIM-*`/`DGV-01`), MITRE ATLAS `AML.T0115` for the retired
  `AML.T0019`, and a single GDPR vocabulary (`Art. 30(1)`).
- MITRE ATLAS entries are documented as the techniques a control *mitigates*
  (`AML.T####`); mitigation/technique mixing was removed.
- `get_crosswalk_for_article()` accepts `art15`, `Art. 15`, `Article 15.4` and
  `15` — the KB is keyed on `artNN`, so display spellings used to return an
  empty crosswalk (CLI `--article` and MCP `get_article` now share the resolver).
- New `tests/test_crosswalk_catalogue.py` pins the ID grammar of all 11
  frameworks, rejects retired identifiers, and asserts full KB coverage.

**MCP server (`scanner/mcp_server.py`)**

- Supports both SDK generations: `mcp >= 2` (`MCPServer`) and `mcp 1.x`
  (`FastMCP`) — a fresh install previously failed at `build_server()` because
  the 2.0 rename was unhandled. 11 tools, version surfaced on both SDKs, and
  the mcp test module now runs instead of skipping.

**Removed**

- `scanner/llm_bridge.py` (the Claude Max HTTP-wrapper bridge) and its tests.
  The optional semantic paths run through the host agent — Claude Code via the
  plugin, or any MCP client — so no local wrapper process, base URL or tunnel is
  needed. Deterministic mode remains the default and stays 100% local.

**Docs**

- README rewritten around the three surfaces (plugin / library / MCP server)
  and "your subscription, two paths"; analyzer tables moved to the skills.
- `plugin.json` / `pyproject.toml` / `scanner.__version__` unified at **0.10.0**.

## [0.9.0] - 2026-10-08

### Added — Digital Omnibus, cross-framework projection, context graph, dossier

- **Digital Omnibus (Regulation (EU) 2026/1744)** support: high-risk obligations
  tracked against the deferred 2 Dec 2027 date while Art. 50 stays on
  2 Aug 2026; timeline skill and countdown updated.
- **Cross-framework projection** — `/ai-act-cross-framework` and
  `eu-ai-act-scan --cross-framework` project a scan onto NIST AI RMF, ISO 42001,
  OWASP LLM/Agentic, GDPR, MITRE ATLAS, SOC 2, ISO 27002, CSA AICM and NIST
  SP 800-53, with "satisfy once, comply everywhere" levers (catalogue corrected
  in 0.10.0).
- **Context graph visualizer** — `/ai-act-graph` writes an interactive HTML
  browser of the scanned architecture (`scanner/visual_graph.py`).
- **Compliance release dossier** — `/ai-act-dossier` binds git commit, file
  SHA-256 digests and statutory grounding into a tamper-evident artefact.
- MCP server grew the matching tools; CLI gained `--cross-framework`, `--graph`,
  `--dossier`.

## [0.8.0] - 2026-07-13

### Added — Article 50 transparency analyzer, grounded Q&A, and assisted mode

- **Real Article 50 detection.** New `article_50_transparency` analyzer (the 22nd
  analyzer) deterministically detects all four Art. 50 transparency obligations:
  AI-interaction disclosure (50(1)), machine-readable synthetic-content marking
  (50(2)), emotion-recognition / biometric-categorisation exposure notice (50(3)),
  and deep-fake / AI-generated-public-interest-text labelling (50(4)) — with
  positive-evidence detection and a no-false-gaps guard for backend-only repos.
  Ported from the CodexAI product scanner. Enforceable 2 Aug 2026 (the Digital
  Omnibus, adopted 29 Jun 2026, deferred high-risk to Dec 2027 but left Art. 50
  untouched).
- Removed the blanket `mt-llm-transparency-gap` from `model_typology` — it fired
  for every detected LLM regardless of whether disclosure existed, double-
  penalising the `transparency` dimension. The dedicated analyzer now owns the
  `transparency` / `content_transparency` dimensions precisely.
- **Grounded offline Q&A** — new `/ai-act-ask` command + `scanner.cli --ask` +
  `scanner.qa.answer_question`. Retrieves over a bundled knowledge base — verbatim
  EU AI Act statute text (`scanner/data/official_eu_ai_act.py`, EUR-Lex CELEX
  32024R1689) + obligation paraphrases + the compound-risk taxonomy — and returns a
  cited answer. Runs 100% locally with no LLM/network by default (mirrors the
  CodexAI "Lexy" deterministic fallback path); the optional LLM path runs through
  the citation guard so no uncited sentence survives.
- **Bundled knowledge graph / ontology** — vendored the full Regulation (EU)
  2024/1689 verbatim text and the typed offline ontology
  (`scanner/data/ontology.py`) for grounding and host-Claude traversal.
- **Assisted mode + settings** — new `scanner.settings` layer (project
  `.eu-ai-act-scanner.toml` + env overrides) surfaced via `/ai-act-settings` and
  `scanner.cli --settings` / `--set` / `--mode`. `mode: assisted` opts into using
  your **own Claude Code** (the host session — no API key, no wrapper) for a
  semantic pass over the deterministic findings, grounded Q&A, and — with
  `auto_apply: true` — applying fixes agentically. `deterministic` (default) keeps
  the historical 100%-local behaviour.

### Changed
- Reconciled the four skewed versions (`plugin.json` 0.5.0, `scanner/__init__.py`
  0.7.0, `pyproject.toml` 0.7.1) to a single **0.8.0**.
- CLI now forces UTF-8 stdout/stderr so `--ask` answers render on Windows
  cp1252/cp437 consoles.

## [0.7.1] - 2026-07-01

### Fixed — lethal_trifecta score could exceed the 0-100 bound

Found while dogfooding the scanner against a large real-world repo: the
`gaps and positives` scoring branch in `analyze_lethal_trifecta`
(`65.0 - len(gaps) * 15 + len(positives) * 5`) had no upper clamp, so a
project with many gated trifecta files and at least one ungated file could
push the score above 100 and crash `scan_project()` on `AnalyzerResult`'s
`score: float = Field(ge=0.0, le=100.0)` validation. Every other branch in
the same function already clamps its bound (`min(95.0, ...)`,
`max(15.0, ...)`); this branch now does too:
`min(100.0, max(35.0, ...))`. Added a regression test
(`test_lethal_trifecta_score_stays_within_bounds_with_many_gated_files`)
that reproduces the overflow with 14 gated files + 1 ungated file.

## [0.7.0] - 2026-06-28

### Fixed — AI-system scope gate (don't score / "fix" non-AI projects)

The compliance model previously rewarded the *presence* of evidence artifacts
regardless of whether the scanned project was an AI system at all. Running
`eu-ai-act-fix <dir> --apply` on a directory with **zero** AI source code still
raised "overall compliance" from 0 → ~60 by writing boilerplate evidence files
(`MODEL_CARD.md`, tests, `Dockerfile`, ...). The EU AI Act only governs *AI
systems* (Art. 3(1)), so a percentage for a non-AI project is meaningless and
the fix loop was effectively gaming its own score.

- **`scanner.analyzers.detect_ai_system`** — new gate keying on the three
  purpose-built AI detectors (`ai_frameworks` detected list, `model_typology`
  typology ≠ `none`, `agent_inventory` runtime signals). `ai_frameworks` is
  AST-import precise; `model_typology` / `agent_inventory` are heuristic and may
  occasionally match non-AI code — the gate intentionally errs toward in-scope
  (a false negative would wrongly drop a real AI system). The generic
  action-verb / deployment-category heuristics are deliberately excluded — they
  match ordinary non-AI code far too aggressively.
- **`ScanResult`** gains `is_ai_system`, `ai_system_signals`, and `scope_note`.
  When no AI signal is found, `scan_project` skips scoring entirely:
  `compliance_scores` is empty, `overall_compliance_pct` is `0.0` (not a
  compliance measure — check `is_ai_system` first), and compliance-framed
  `risk_indicators` / `recommendations` / `incident_grounding` are suppressed.
- **`scanner.fix_loop`** — `rank_gaps` returns `[]` for an out-of-scope result,
  and `run_fix_loop` short-circuits after the baseline scan: it proposes
  nothing and writes nothing. `FixLoopResult` gains `is_ai_system` / `scope_note`.
- **CLI / fix-loop markdown** render a "Not an AI system — out of EU AI Act
  scope" banner instead of a percentage; the `/ai-act-scan` and
  `/ai-act-scan-fix` commands check `is_ai_system` before reporting.
- Tradeoff: an AI system built only on a framework the scanner doesn't yet
  recognise is treated as out of scope (a false negative) rather than scored
  on boilerplate. The gate reuses the scanner's existing AI detectors, so its
  coverage tracks theirs — add an analyzer/framework signal to widen scope.

## [0.6.0] - 2026-06-28

### Added — deterministic obligations, an autonomous fix loop, and a Claude Max bridge

Five new modules port the production-hardened optimizations from the
`regenold-eu-ai-act-rag` system into the scanner and close the scan→fix loop.

- **`scanner/obligations.py` — deterministic operator-role + obligation inference.**
  A closed-vocabulary code-signal scan (ported in spirit from regenold's
  `entity_extractor.py`) infers which EU AI Act role(s) the scanned codebase occupies
  (provider / deployer / GPAI provider) and back-fills `applicable_roles` on every
  **gap** finding from the roles that actually owe its articles
  (`scanner.data.role_obligations`). `ScanResult` now carries `inferred_roles`. Runs
  automatically inside `run_all_analyzers` (gap findings only, idempotent, never
  overwrites analyzer-level tags).
- **`scanner/grounding.py` — authoritative article text + a citation guard.**
  `OBLIGATION_TEXT` covers every article in `kb.ARTICLE_TO_DIMENSIONS` with a faithful
  paraphrase grounded in the verbatim EUR-Lex prose; `filter_unsupported_sentences`
  (ported from regenold's `citation_guard.py`) drops any LLM sentence not supported by
  its cited articles. Anti-hallucination layer for the optional LLM paths.
- **`scanner/refs.py` — single-source EU AI Act citation converter.** Bridges the
  three citation vocabularies in the codebase (bare `14(4)`, display `Art. 13 & 50`,
  canonical `Art. 25(4)`) and the user-facing `Article 14.4` form.
- **`scanner/llm_bridge.py` — Claude Max bridge.** Routes the scanner's optional LLM
  calls through a local Claude-Code subscription wrapper
  (`EU_AI_ACT_SCANNER_LLM_BASE_URL`, default `http://127.0.0.1:8000`, also reachable
  over a Cloudflare tunnel) instead of a metered API key — so the LLM-assisted paths
  run on a Claude Max subscription. Includes the ported multi-strategy JSON extractor
  and structural-truncation heuristic from regenold's `graph_rag.py`. Fully graceful;
  never blocks a scan. `eu-ai-act-scan --llm-status` reports config + live health.
- **`scanner/fix_loop.py` — autonomous scan→fix→rescan loop.** New `eu-ai-act-fix`
  command. Ranks gaps, generates deterministic remediations validated against the
  analyzers' own positive-detection patterns (LLM-drafted fallback when the bridge is
  enabled), and in `--apply` mode writes each fix, re-scans, and **reverts any fix that
  regresses another dimension** (the antifragile property) before converging. Defaults
  to a safe dry-run; compliance docs use `<FILL IN: …>` placeholders — never fabricated.

### Changed

- `scanner/analyzers/_base.py`: the optional `llm_assess` helper now delegates to the
  Claude Max bridge; fixed the `ast.Str` Python 3.14 deprecation.
- `eu-ai-act-scan --markdown` now reports the inferred operator role(s).

## [0.5.0] - 2026-06-13

### Added — Art. 50 limited-risk transparency skill

New `eu-ai-act-article-50-transparency` skill, closing the Art. 50 coverage gap
flagged in the authoring meta-skill's own coverage audit (Art. 50 was listed as a
required topic with no dedicated decision-tree skill). It encodes the per-paragraph
**provider vs deployer** split — Art. 50(1) provider interaction-disclosure,
Art. 50(2) provider synthetic-content marking, Art. 50(3) deployer emotion/biometric
notice, Art. 50(4) deployer deep-fake disclosure — with a decision tree, a Common
Rationalizations table, and two cross-cutting guards: the **GPAI + Art. 50 dual
trigger** (a GPAI generating content is covered by Art. 50(2) by its own terms, and
by Art. 50(1) when it interacts with natural persons, on top of the Art. 53 GPAI
duties), and the **classify-first rule** (a general-purpose chatbot is limited-risk
and owes Art. 50(1) alone — do not stack high-risk Art. 13 transparency unless the
system is independently high-risk). Application date 2 August 2026; penalty tier
Art. 99(4). This is the scanner-side counterpart of the same legal-accuracy guards
added to the CodexAI Lexy RAG engine.

### Changed

- `plugin.json`: registered the new skill, bumped to 0.5.0, and added Art. 50
  limited-risk transparency to the description (14 article-grounded skills).
- `eu-ai-act-reference` and `eu-ai-act-gpai-classification` now cross-reference the
  new skill (the Art. 50 routing pointer and the GPAI dual-trigger).

## [0.4.0] - 2026-06-05

### Added — real-world incident grounding + MCP server

Turns every finding from a normative gap into an evidence-based one: each gap is
crosswalked to the documented incidents that exploited its class, mapped to the
frameworks security teams already report against.

**Incident corpus** (`scanner/data/incidents.json` + `scanner/data/incident_corpus.py`):

- A curated, reviewed-tier subset of the open **GenAI & Agentic AI Security
  Incidents** dataset (`emmanuelgjr/genai-incidents`, **CC-BY-4.0**) — real-world
  and research incidents aggregated from AIID, OECD AIM, AIAAIC, MITRE ATLAS,
  AVID, the MIT AI Risk Repository, NVD, GHSA, OSV, garak, promptfoo, and others.
- Each incident carries its native taxonomy verbatim: OWASP Top 10 for LLM
  Applications (2025), OWASP Agentic (ASI) Top 10, NIST AI RMF, MITRE ATLAS
  techniques + tactics, plus documented mitigations and CVE IDs.
- Bundled offline (ships with the package via `package-data`); no network at
  scan time. Regenerated deterministically by `scripts/sync_incident_corpus.py`
  (`pip install -e ".[sync]"` from this repository), which selects a
  coverage-complete subset so every KB dimension and threat category is
  groundable.

**Crosswalk + grounding** (`scanner/data/incident_crosswalk.py`,
`scanner/incident_grounding.py`):

- Maps the scanner's vocabulary (KB dimensions, agentic threat categories,
  EU AI Act article refs) to the incident taxonomy. Pure, deterministic, offline.
- New public API on `scanner`: `incidents_for_dimension`, `incidents_for_article`,
  `incidents_for_threat`, `incidents_for_finding`, `incident_corpus_stats`.
- `Finding` gains `related_incidents: list[str]`; gap findings are auto-grounded
  in `run_all_analyzers` (`_attach_incident_grounding`).
- `ScanResult` gains `incident_grounding: dict[str, list[str]]` — worst-scoring
  dimensions paired with the incidents that exploited them.

**MCP server** (`scanner/mcp_server.py` + `.mcp.json`):

- Roadmap v0.4 item delivered: `eu-ai-act-scan-mcp` exposes seven tools over the
  Model Context Protocol (`scan_project`, `list_dimensions`, `get_article`,
  `incidents_for_dimension`, `incidents_for_threat`, `incidents_for_article`,
  `incident_corpus_stats`) so non-Claude-Code agents can call the same engine.
  Tool logic is plain importable functions; the `mcp` SDK is an optional extra
  (`pip install -e ".[mcp]"` from this repository).

**Plugin surface**:

- New command `/ai-act-incidents <dimension|article|threat>` and CLI flag
  `eu-ai-act-scan --incidents KEY [--limit N]`; `--markdown` output now includes
  a "Real-world incident grounding" section.
- New skill `eu-ai-act-incident-grounding` (authored to the plugin standard:
  article-cited, audience-tiered, Common Rationalizations table, Official-Journal
  + dataset source footer).
- Plugin: 3 → 4 commands, 12 → 13 skills.

### Changed

- `pyproject.toml`: `[mcp]` and `[sync]` optional-dependency extras; package-data
  ships `scanner/data/*.json`; second console script `eu-ai-act-scan-mcp`.
- README + plugin description rewritten around the three-deliverable framing
  (plugin + library + MCP server) and the incident-grounding feature; corrected
  a stale "19 dimensions" reference to 23.

## [0.3.0] - 2026-05-03

### Added — agent-aware analyzers and four-axis compound-risk taxonomy

Backports the agentic-AI scanner work from CodexAI (the proprietary upstream
compliance platform), grounded in Nannini et al. (2026), *AI Agents under EU
Law: A Compliance Architecture for AI Providers*.

**Seven new analyzers** (registry now totals 21):

- `agent_inventory` — detects MCP clients, OpenAI Assistants v2, browser-use /
  Playwright agents, code-interpreter sandboxes (e2b, Daytona). Categorises
  deployments (healthcare → MDR / Annex I(A), finance, employment, etc.) and
  derives an action-verb taxonomy (`send_email`, `execute_code`,
  `authorize_payment`, ...). Flags missing inventory artefacts.
- `privilege_minimization` — flags the prompt-as-control antipattern
  ("don't delete files" in a system prompt), open exec on model output,
  long-lived hard-coded credentials, OAuth scope over-grant (e.g. requesting
  `gmail.send` while only reading), and recognises a `tools-permissions.yaml`
  permission registry.
- `runtime_drift` — flags floating model IDs (`gpt-4o`) over pinned ones
  (`gpt-4o-2024-08-06`), inline prompts vs. versioned prompt files, missing
  tool-catalogue manifests, and absence of an Art. 3(23) substantial-modification
  procedure.
- `regulatory_perimeter` — emits triggered-instrument signals for adjacent EU
  legislation: GDPR (CRM signals), Data Act (IoT / MQTT), CRA (CLI
  entry-points in `pyproject.toml`), MDR (FHIR / DICOM), NIS2 (OPC-UA /
  Modbus). Flags missing Step-9 adjacent-legislation documentation.
- `lethal_trifecta` — AEPD rule-of-2 detector: untrusted input + sensitive
  data + autonomous state-change without a human-oversight gate (Spanish DPA
  18 Feb 2026 guidance, aligned with Simon Willison's framing and Meta's 31
  Oct 2025 framework).
- `model_typology` — foundation / generative / decision-support / perception
  classification with Annex grounding.
- `cloud_deployment` — cloud-provider-specific control patterns and shared-
  responsibility flags.

**Four new compliance dimensions** (KB now totals 23):

- `agent_inventory` (Art. 11 / Annex IV) — documented external-action surface.
- `tool_governance` (Art. 14 / Art. 15(4)) — per-tool least-privilege scopes.
- `regulatory_perimeter` (Art. 25 / Art. 25(4) / Art. 3(23)) — perimeter
  classification with Art. 25(4) agreements.
- `runtime_drift` (Art. 3(23) / Art. 12 / Art. 72) — drift detection against
  the conformity-assessment baseline.

**New data modules** under `scanner.data`:

- `agentic_taxonomy` — four compound-risk axes (cascading, emergent,
  attribution, temporal), threat-category cross-walks (Kim et al., Hammond
  et al., OWASP Top-10 Agentic, AEPD), and seven agent archetypes.
- `role_obligations` — operator-role obligation registry covering the six NLF
  roles plus `gpai_provider`, `gpai_systemic_provider`, and the
  `extraterritorial_non_eu` modifier (MSR Art. 4 / AI Act Art. 74).

### Changed

- `Finding` model now carries `compound_risk_type`, `applicable_roles`, and
  `threat_categories` fields. Findings emitted by the four agent-aware
  analyzers are auto-tagged with their compound-risk axis via
  `_apply_default_taxonomy_tags`. Per-analyzer overrides win over defaults.
- `ARTICLE_TO_DIMENSIONS` map extended for Art. 11, 12, 14, 15, 25, 72.
- README rewritten with a separate "Agent-aware analyzers" table and a
  reference to the [arXiv preprint](https://arxiv.org/abs/2504.06255).
## [0.2.0] - 2026-04-19

### Added — full EU AI Act skill harness for law practitioners

Expanded from 3 to 12 skills with a consistent authoring standard. Every skill now
cites articles + paragraphs, states its audience (engineer / compliance officer /
legal counsel / deployer), includes a Common Rationalizations table, and ends with
a "Source of truth" reference to the Official Journal.

- `authoring-eu-ai-act-skills` — meta-skill enforcing the authoring standard for
  every skill in the plugin. Use it to add new skills or audit existing ones.
- `eu-ai-act-article-5-prohibited` — decision tree for the eight Art. 5(1)
  prohibited-practice categories, including the profiling exception-to-derogation.
- `eu-ai-act-article-6-classification` — high-risk classification via Art. 6 +
  Annex III, including the Art. 6(3) derogation applied strictly.
- `eu-ai-act-fria-guide` — Fundamental Rights Impact Assessment requirements under
  Art. 27, including trigger conditions (deployer + domain), the seven required
  contents, and the DPIA interaction.
- `eu-ai-act-operator-roles` — six operator roles with Art. 25 role-flip rules.
- `eu-ai-act-gpai-classification` — GPAI definition, systemic-risk threshold
  (Art. 51(2) 10^25 FLOPs), Art. 53 vs. Art. 55 obligation split, open-source
  exemption.
- `eu-ai-act-annex-iv-guide` — nine Annex IV sections required for Art. 11
  technical documentation, with concrete evidence guidance per section.
- `eu-ai-act-timeline` — Art. 113 staggered application dates and Art. 111
  transitional provisions.
- `eu-ai-act-penalties` — three-tier Art. 99 fine structure, Art. 101 GPAI fines,
  Art. 99(6) SME cap, and Art. 99(7) factors considered.

### Changed

- `using-eu-ai-act-scanner`, `interpreting-findings`, `eu-ai-act-reference` —
  rewritten against the new authoring standard. Added audience tiering, article
  citations, stronger cross-references, and Common Rationalizations tables.

## [0.1.0] - 2026-04-19

Initial public release. Extracted from [CodexAI](https://antifragile-ai.net) with
compliance-platform-specific logic (risk classifier, maturity assessor, roadmap
engine, documentation generators) removed.

### Added
- 14 EU AI Act analyzers covering AI frameworks, data pipelines, human oversight,
  security controls, fairness testing, test suites, logging/monitoring,
  documentation, configuration, agent cascades, adversarial robustness,
  Terraform, CloudFormation + Kubernetes, and CI/CD + Dockerfile.
- Knowledge base with 19 compliance dimensions and article → dimension map.
- Claude Code plugin with three commands (`/ai-act-scan`, `/ai-act-scan-fix`,
  `/ai-act-article`) and three skills (`using-eu-ai-act-scanner`,
  `interpreting-findings`, `eu-ai-act-reference`).
- CLI entry point `eu-ai-act-scan` with JSON / Markdown / article-filtered output.
- Python library API (`from scanner import scan_project`).
- Optional LLM-assisted analysis behind `EU_AI_ACT_SCANNER_LLM=true` env var.
- Test fixture AI project for deterministic end-to-end tests.

### Not yet included (roadmap)
- FastAPI router (Phase 2).
- MCP server wrapper (Phase 3).
- Baseline / diff mode (Phase 4).
