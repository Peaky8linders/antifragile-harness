# Antifragile Harness

> **Know in 60 seconds what the EU AI Act and enterprise security reviews will ask of your AI product:** what to fix before launch, what unblocks enterprise deals, and what can wait until December 2027.

Free and open source (Apache-2.0). It runs fully offline, so your code never leaves your machine. Use it from Claude Code, any MCP client, or a terminal.

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
![Status: alpha](https://img.shields.io/badge/status-alpha-orange)
<!-- countdown-badge -->![Article 50 countdown](https://img.shields.io/badge/Art.%2050%20transparency-in%20force-brightgreen)<!-- /countdown-badge -->

## For founders: the 60-second check

**1. Install [uv](https://docs.astral.sh/uv/) once**, unless `uv --version` already works. The plugin uses it to run the engine it carries, so there is nothing else to install.

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh                                     # macOS / Linux
powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"  # Windows
```

**2. Add the plugin inside Claude Code**, then restart Claude Code:

```bash
/plugin marketplace add Peaky8linders/antifragile-harness
/plugin install antifragile-harness@antifragile-harness
```

**3. Open your project in Claude Code and run:**

```bash
/ai-act-quickstart
```

The first start after installing takes a little longer while uv fetches the engine's dependencies (and Python 3.14 or newer, if you don't have it); after that it runs offline.

Using Gemini CLI, Antigravity, Codex, Copilot or Cursor? See [other coding agents](#gemini-cli-antigravity-codex-copilot-and-cursor). Claude Desktop or another MCP client? See [MCP server for other clients](#mcp-server-for-other-clients).

Cloned a repository you did not write? Run `/agent-security` before you open it with an agent: it checks for the start-up commands and hidden instructions the 2026 worms planted, for any product, AI or not.

### What you get back

A plain-English brief in three buckets, short enough to paste into a customer security questionnaire or an investor memo:

1. **Fix before shipping (live today):** the Art. 50 transparency duties (in force since 2 August 2026), exposed secrets, and risky MCP servers or Claude Code settings.
2. **Unblock enterprise deals:** what SOC 2, GDPR and OWASP reviews will ask for, plus the single fixes that count toward several frameworks at once.
3. **Roadmap:** the high-risk duties the Digital Omnibus moved to 2 December 2027, so you know what can wait.

Here is the brief for a small demo support chatbot (an OpenAI-backed FastAPI endpoint plus a permissive `.claude/settings.json`), trimmed:

```text
# Founder AI Compliance Brief

**Headline:** demo-chatbot: fix 2 ship-blocker(s) first (live Art. 50 / security risks), then 7 enterprise deal item(s).
**Action Summary:** 2 fix before shipping | 7 enterprise deal blockers | 2 roadmap (2 Dec 2027)

## 1. Fix Before Shipping (Live Today)
- **Conversational AI surface with no Art. 50(1) AI-interaction disclosure** (`app.py`) — _30 min_. Add a clear UI/API notice ('You are interacting with an AI assistant') …
- **Overprivileged Claude Code permissions configuration** (`.claude/settings.json`) — _15 min_. Remove `bypassPermissions` and `Bash(*)`; allowlist only the specific test/lint commands your repo needs.

## 2. Unblock Enterprise Deals (SOC 2 / GDPR / OWASP)
- **No adversarial testing detected** — _Half day_. Add a `tests/` suite covering prompt-injection refusal, schema validation, and domain accuracy/bias checks in CI.
- **LLM system lacks prompt injection guards** — _1-2 hours_. Add system/user prompt boundaries and input/output guardrails around untrusted user text passed to LLMs.
…
```

**What it is not:** legal advice or a compliance verdict. It reads code and configuration, cites the article text behind each finding, and leaves the legal judgement to you and your counsel.

---

## Under the hood

**One repo, three ways to run it:**
1. A **Claude Code plugin** — **15 slash commands** (`/ai-act-quickstart`, `/ai-act-scan`, `/ai-act-security-review`, `/ai-act-scan-fix`, `/ai-act-article`, `/ai-act-incidents`, `/ai-act-ask`, `/ai-act-graph`, `/ai-act-cross-framework`, `/ai-act-dossier`, `/ai-act-settings`, `/ai-act-feedback`, `/cra-scan`, `/agent-security`, `/agent-risk`) backed by **17 skills**. Semantic depth comes from **your own Claude Code session** — your existing subscription, no API key, no wrapper.
2. A **Python library & CLI** (`from scanner import scan_project` / `antifragile-scan`) — **25 deterministic analyzers** (including `mcp_toolchain`, `claude_code_security`, and AST-gated Art. 50 transparency), operator-role inference, incident grounding, offline SARIF 2.1.0, local baselines, autonomous startup/regulatory fix loop, deterministic precision/recall/F1 meta-benchmark, and a **versioned 12-framework projection** (including OJ-cited **EN 18286:2026** CEN/CENELEC JTC 21 QMS).
3. An **MCP server** (`antifragile-scan-mcp`) — **15 hardened MCP tools** over stdio (or behind your own authenticated Streamable HTTP proxy), with validated paths, symlink/traversal guards, `openWorldHint=False`, destructive-action annotations, and stdout hygiene.

Every finding is **grounded twice**: in the regulation text (article + paragraph citations, EUR-Lex verbatim) and in **real-world incidents** — a vendored, reviewed-tier subset of the open [GenAI & Agentic AI Security Incidents dataset](https://huggingface.co/datasets/emmanuelgjr/genai-incidents) (CC-BY-4.0, mapped to OWASP LLM Top 10 2025, OWASP Agentic Top 10, NIST AI RMF, MITRE ATLAS). A gap stops being "you have no prompt-injection defence" and becomes "…and here are the documented incidents where exactly that gap was exploited, with the published mitigations."

Gaps about an AI agent also name their entry in OWASP's [Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/), for example `ASI04 Agentic Supply Chain Vulnerabilities`, in the JSON and SARIF output (`owasp_asi`). The label says what kind of risk a gap is, not how bad it is.

---

## Works With Claude Code Security & Claude Compliance API

The core scanner is **100% offline** — zero network calls, zero telemetry — and plugs cleanly into Anthropic's Claude security/compliance ecosystem and standard AppSec tooling:

- **Claude Code Security ([`code.claude.com/docs/en/claude-security`](https://code.claude.com/docs/en/claude-security))**:
  - Pairs directly with Anthropic's official **`claude-security@claude-plugins-official`** (`/claude-security`, `/threat-model` → `THREAT_MODEL.md`, `/security-review`) and **`security-guidance@claude-plugins-official`**.
  - Audits `.claude/settings.json` for least-privilege permissions (`permissions.allow` / `permissions.deny`, `enableAllProjectMcpServers`, hooks, OpenTelemetry) and ships an opt-in pre-tool secret blocker at [`hooks/sensitive-data-guard.json`](hooks/sensitive-data-guard.json).
  - Run `/ai-act-security-review` or pass local JSON / Markdown / SARIF reports into `--ingest-claude-security <report>` (or MCP tool `ingest_security_reports`). Automatically **honors Claude Security's adversarial verification panel** (filtering mitigated/refuted/false-positive items) and maps confirmed issues to **EU AI Act Art. 15(4) & Art. 9(2)**.
- **Anthropic Claude Compliance API (Opt-In Offline Ingestion)**:
  - Enterprise and Team deployers can pull a local, read-only org snapshot via [`scripts/fetch_claude_compliance.py`](scripts/fetch_claude_compliance.py) (`anthropic-version: 2026-10-21`, env `ANTHROPIC_COMPLIANCE_ACCESS_KEY`) covering `/v1/compliance/activities`, `/v1/compliance/groups`, `/v1/compliance/organizations/{org_uuid}/user_preferences`, and `/v1/compliance/apps/sessions/remote/{id}/messages`.
  - Feed the local export into `--ingest-compliance-api compliance-api-export.json` (or MCP `ingest_security_reports`) to verify **Art. 12(1) / Art. 26(6) ≥180-day audit retention**, **Art. 26(2) group governance**, clean *Instructions for Claude* / *Cowork Global instructions* (**Art. 14(1) / Art. 50(1)**), and **Art. 14(4)** remote-session approvals — while keeping the scanner engine strictly offline.
- **SARIF 2.1.0 & Anthropic Legal Plugin Interop**:
  - **Two-way SARIF 2.1.0**: export offline SARIF (`--sarif eu-ai-act.sarif.json` / MCP `export_sarif`) to GitHub Code Scanning or VS Code, and ingest local SARIF (`--ingest-sarif semgrep.sarif` / MCP `ingest_security_reports`) from **Semgrep, Bandit, Snyk, CodeQL, or GHAS** into EU AI Act Art. 15(4) scores and cryptographic release dossiers.
  - **Contract Review Playbook**: drop [`playbooks/ai-act-contract-positions.yaml`](playbooks/ai-act-contract-positions.yaml) into Anthropic's Legal Plugin (`/review-contract`) to check Art. 25(1) silent provider flips, Art. 26(6) 6-month audit logs, and Art. 73 incident notice clauses.

---

## ⏳ Enforcement countdown

The EU AI Act applies in waves. The **Digital Omnibus (Regulation 2026/1744, in force 27 July 2026)** deferred high-risk obligations — but deliberately **left Article 50 transparency untouched**, making it the sharpest live deadline.

<!-- countdown-table:start -->
| Milestone | Articles | Date | Status |
|---|---|---|---|
| Prohibited practices | Art. 5 | 2 Feb 2025 | ✅ in force |
| GPAI model obligations | Art. 53 / 55 | 2 Aug 2025 | ✅ in force |
| **Transparency** | Art. 50 | 2 Aug 2026 | ✅ in force |
| New prohibitions (NCII/CSAM) | Art. 5(1)(ba)/(bb) | 2 Dec 2026 | ✅ in force |
| High-risk (Annex III) | Art. 9-15 / 17 / 27 | 2 Dec 2027 | ⏳ T-346 days |

_Countdown generated 2026-12-21 by `scripts/update_readme_countdown.py` (refreshed weekly in CI). The Digital Omnibus deferred high-risk to Dec 2027 but left Article 50 at 2 Aug 2026._
<!-- countdown-table:end -->

**Run this to see where you stand:**

```python
from scanner import scan_project

result = scan_project("./my-ai-project")
if not result.is_ai_system:
    print(result.scope_note)  # not an AI system — out of scope, no score
else:
    print(f"Overall compliance score: {result.overall_compliance_pct}%")
    print("Worst-scoring dimensions (fix these first):")
    for dim_id, score in sorted(result.compliance_scores.items(), key=lambda x: x[1])[:5]:
        print(f"  [{score:>3}%] {dim_id}")
```

Or the one-line Claude Code versions:

```
/ai-act-quickstart ./my-app
/ai-act-scan ./my-app
```

---

## Why this scanner, not another checker

- **Versioned 12-framework projection, not label soup.** A pinned crosswalk catalogue maps **every** EU AI Act dimension and article across **12 frameworks** — NIST AI RMF 1.0, ISO/IEC 42001:2023, **CEN/CENELEC JTC 21 EN 18286:2026** (harmonised AI QMS standard, OJ-cited), OWASP LLM 2025, OWASP Agentic Top 10, GDPR, MITRE ATLAS, SOC 2, ISO 27002, NIST SP 800-53, NIST AI 600-1 and CSA AICM — each tagged with its **legal force** (code evidence *supports* voluntary controls; binding law such as GDPR is reported as not assessed), with **"Satisfy Once, Comply Everywhere" levers** showing which single fix supports controls in the most frameworks. Control IDs are the published ones (no invented identifiers), and **every gap control names the real-world incidents that exploited its class**.
- **Evidence-linked, calibrated findings.** Every finding carries file, line number, article, confidence, and severity — and the scanner distinguishes code fact from inference. Scores are evidence measures, never compliance verdicts.
- **Incident-grounded gaps.** Each gap links to documented real-world incidents (OWASP/MITRE/NIST IDs + mitigations) — evidence input for Art. 9 risk management and Art. 72 post-market monitoring.
- **Role-aware obligations & Digital Omnibus applicability.** Deterministic provider / deployer / GPAI-provider inference scopes which articles *you* actually owe, backed by `regulatory_applicability` for exact as-of dates under Regulation (EU) 2026/1744.
- **Local-first, offline by default.** Pure static analysis, no network, no telemetry. Semantic review happens in *your* Claude Code session or MCP client — never a headless credential wrapper.
- **Fixes that cannot fake a score.** `antifragile-fix` (`--fix --startup` or regulatory profile) plans a fix for every gap. The starter files it writes are marked, and the scanner ignores them until you finish them, so a score only moves when the product changes. Real fixes (Pro) are re-scanned and **rolled back unless their gap is actually gone**. Track progress per PR with `--save-baseline` / `--diff-baseline`.

---

## What the scanner looks at

**25 analyzers**, all deterministic static analysis:

- **Baseline (14):** AI frameworks · data pipeline · human oversight (Art. 14) · security controls (with line numbers) · fairness testing · test suite · logging/monitoring (Art. 12) · documentation · configuration · agent cascade · adversarial robustness (Art. 15) · Terraform · CloudFormation/K8s (with test-fixture exclusion) · CI/Dockerfile.
- **Agent-aware (7)** — grounded in Nannini et al. (2026), *AI Agents under EU Law*: agent inventory · privilege minimization · runtime drift (Art. 3(23)) · regulatory perimeter (GDPR/Data Act/CRA/MDR/NIS2 adjacency) · lethal-trifecta (AEPD rule-of-2) · model typology · cloud deployment.
- **Agentic Supply Chain & Claude Code DevSecOps (3):** **`coding_agent_security`** (start-up commands, hidden instructions, switched-off approvals, CI agents strangers can start, package settings, for every coding agent) · **`mcp_toolchain`** (MCP tool poisoning, SSRF, unpinned `npx -y`/`uvx`, hardcoded `.mcp.json` secrets, unauthenticated remote servers) · **`claude_code_security`** (`.claude/settings.json` least-privilege permissions, `enableAllProjectMcpServers`, unsafe hooks, `claude-security@claude-plugins-official` & PR review workflows).
- **Transparency (1):** **AST-gated Article 50** — chatbot disclosure (50(1)), executable synthetic-content C2PA/watermark marking (50(2), immune to disabled literals and roadmap comments), emotion/biometric notice (50(3)), deep-fake labelling (50(4)). In force since 2 August 2026.

Findings aggregate into **23 compliance dimensions** (`scanner/kb.py`), auto-tagged with compound-risk axis and operator roles. Run `antifragile-scan --benchmark` to verify analyzer precision/recall/F1 deterministically offline.

**Precision rules, learned from real startup repos.** A placeholder key in a README, a `print()` in a docs example or a planning note is never reported as a code gap; generated build output (`.next/`, `coverage/`, ...) is skipped; rate-limit and input-validation checks apply only to code that serves an endpoint; Art. 10 training-data checks need actual training code; agent checks need a real agent framework, not the word "agent". The founder brief also leaves out duties owed only by other roles (for example provider-only Annex IV paperwork for a deployer) and says so. Each rule has a decoy in the benchmark corpus.

---

## Semantic depth: your subscription, two paths

The scanner never calls an LLM headlessly. When you want more than deterministic scores:

- **In Claude Code (assisted mode):** run `/ai-act-settings` and set `mode=assisted` — slash commands use your host session (your existing subscription, no API key) for semantic review, grounded Q&A, and applying fixes. The deterministic scores stay the objective baseline.
- **Outside Claude Code:** run the **MCP server** (see [MCP server for other clients](#mcp-server-for-other-clients)) from any MCP client — same engine, client's own model, no wrapper.

---

## Install

**Claude Code plugin (`antifragile-harness`)**: the 15 commands, 17 skills and the
15-tool MCP server. It needs [uv](https://docs.astral.sh/uv/) on your `PATH`, which it uses to
start the engine bundled in its own files, so there is no separate engine install. Install uv
once, unless `uv --version` already works:

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh                                     # macOS / Linux
powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"  # Windows
```

This repository is its own plugin marketplace (`.claude-plugin/marketplace.json`), so inside
Claude Code run:

```bash
/plugin marketplace add Peaky8linders/antifragile-harness
/plugin install antifragile-harness@antifragile-harness
```

Restart Claude Code. The plugin's MCP server runs `uvx --system-certs --python ">=3.14" --from ${CLAUDE_PLUGIN_ROOT} antifragile-scan-mcp`,
so the engine always matches the plugin version and `/plugin update` updates both. The first
start downloads the engine's dependencies (and Python, if uv has none yet); later starts run
offline from uv's cache. Slash commands that need the command-line engine run it the same way.
`--python ">=3.14"` runs the engine on a Python that still gets bug fixes: uv uses one you
already have, or downloads a current build once.
`--system-certs` makes uv trust your system's certificates, so the first start also works behind
antivirus software or a company proxy that inspects HTTPS. It needs uv 0.11.0 or later
(`uv self update`).

Installed it before the rename, as `eu-ai-act-scanner`? That copy stops loading once its
marketplace picks up the new name. Remove it from a terminal, then run the two commands above.
Settings in an existing `.eu-ai-act-scanner.toml` keep working. An engine you installed
separately with pipx is no longer needed either.

```bash
claude plugin uninstall eu-ai-act-scanner@eu-ai-act-scanner
claude plugin marketplace remove eu-ai-act-scanner
pipx uninstall eu-ai-act-scanner-plugin    # only if you installed the old engine with pipx
```

**Troubleshooting: `/mcp` shows `plugin:antifragile-harness:antifragile-harness` as "Failed to
connect".** The usual causes:

- uv is not on the `PATH` Claude Code was started with. Run `uv --version` in the shell you
  start Claude Code from; if it is not found, install uv as above and restart Claude Code.
- The first start ran past Claude Code's 30-second startup limit while uv downloaded
  dependencies. Reconnect from `/mcp`. On a slow connection, set the `MCP_TIMEOUT`
  environment variable to `120000` (milliseconds) before starting Claude Code.

The slash commands still load without the server, but Claude cannot call the 14 scanner tools
until `/mcp` shows it connected.

### Gemini CLI, Antigravity, Codex, Copilot and Cursor

The same repository carries a manifest for each of these agents. All of them get the 17 skills
and the MCP server; the slash commands are Claude Code's. Each needs uv, as above.

```bash
gemini extensions install https://github.com/Peaky8linders/antifragile-harness   # Gemini CLI
agy plugin install https://github.com/Peaky8linders/antifragile-harness           # Antigravity CLI
codex plugin marketplace add Peaky8linders/antifragile-harness                     # Codex: add the catalogue,
codex plugin add antifragile-harness@antifragile-harness                           #   then install the plugin
copilot plugin marketplace add Peaky8linders/antifragile-harness                   # GitHub Copilot CLI: add the catalogue,
copilot plugin install antifragile-harness@antifragile-harness                     #   then install the plugin
```

In VS Code, run **Chat: Install Plugin from Source** with the repository URL. For the others, copy
the repository into a folder named `antifragile-harness` in the agent's plugin folder:
`~/.gemini/config/plugins/` for the Antigravity app, `~/.cursor/plugins/local/` for Cursor and
`~/.grok/plugins/` for the Grok Build terminal. The admin of a Cursor team marketplace can also
import the repository.

What has been tried, as of December 2026:

- **Codex** (CLI 0.162.0, Windows): installed from a local copy of this repository. The 16 skills
  it had then loaded, and the MCP server connected with its 14 tools.
- **Antigravity** (app 2.42.0, Windows): the app finds the plugin and turns it on. It was not signed
  in, so the skills and the MCP server have not been confirmed.
- **Gemini CLI, Copilot, VS Code, Cursor and Grok Build**: checked against each vendor's
  documentation only, not yet loaded.

If one fails to load, please open an issue.

### MCP server for other clients

Same engine, any MCP client, the client's own model. With uv installed, add this to the
client's MCP configuration:

```json
{ "mcpServers": { "antifragile-harness": { "command": "uvx", "args": ["--system-certs", "--python", ">=3.14", "--from", "git+https://github.com/Peaky8linders/antifragile-harness", "antifragile-scan-mcp"] } } }
```

Append `@<release tag>` to the URL to pin a version. The command-line engine runs the same way,
for example `uvx --system-certs --python ">=3.14" --from git+https://github.com/Peaky8linders/antifragile-harness antifragile-scan ./my-app --founder`.

> **There is no PyPI package.** Always run the engine from this repository; no PyPI package
> is this project. `pip install antifragile-harness` is not ours, and
> `pip install eu-ai-act-scanner` installs an unrelated third-party project that owns that
> name. The engine's commands are `antifragile-scan`, `antifragile-scan-mcp` and
> `antifragile-fix`.

Working on the engine itself? See [CONTRIBUTING.md](CONTRIBUTING.md). With its development
install active, this repository's own [`.mcp.json`](.mcp.json) runs `antifragile-scan-mcp` from
your environment.

**15 MCP Tools:** `founder_triage` (start here), `scan_project`, `project_cross_framework`, `ingest_security_reports` (Claude Code Security, SARIF, Claude Compliance API), `remediation_loop`, `export_sarif`, `generate_dossier`, `generate_visual_graph`, `regulatory_applicability`, `get_article`, `list_dimensions`, `incidents`, `agentic_taxonomy`, `check_agent_security` (is it safe to open a repository with a coding agent; any product), `agent_risk_worksheet` (OWASP AIVSS evidence for an agent you build). Responses are **concise by default** (scores, top gaps with file:line, a plain-English brief); pass `response_format="detailed"` for full data, and page large scans with `area`, `limit` and `offset`.

`scan_project` also returns `agentic_recommendations`: the compound-risk taxonomy mitigations and evidence for the agentic risk axes the scan detected, each tagged `act_required` (with the EU AI Act provision) or `paper_suggested` (with the paper line). `agentic_taxonomy` browses that catalogue directly, optionally filtered to one risk axis.

---

## Usage

**Claude Code:** `/ai-act-quickstart ./my-app` · `/ai-act-scan ./my-app` · `/ai-act-security-review` · `/ai-act-scan-fix --startup --top 3` · `/ai-act-article art50` · `/ai-act-incidents art15` · `/ai-act-ask "…"` · `/ai-act-graph` · `/ai-act-cross-framework` · `/ai-act-dossier` · `/ai-act-settings` · `/ai-act-feedback` · `/cra-scan` · `/agent-security` · `/agent-risk`

**Python:**

```python
from scanner import scan_project, incidents_for_article, run_fix_loop

result = scan_project("./my-app", cross_framework=True)
for inc in incidents_for_article("art15", limit=3):
    print(inc.id, inc.title)

fix = run_fix_loop("./my-app", apply=False, profile="startup")  # dry-run plan; --apply to write
```

**CLI:** `antifragile-scan ./my-app --founder` · `--markdown` · `--article art50` · `--cross-framework` · `--sarif [FILE]` · `--ingest-sarif FILE` · `--ingest-compliance-api FILE` · `--ingest-claude-security FILE` · `--save-baseline [FILE]` · `--diff-baseline [FILE]` · `--fix [--startup] [--apply]` · `--benchmark` · `--incidents art15` · `--ask "…"` · `--dossier` · `--graph` · `--settings` / `--set mode=assisted` · `--cra` · `--cra-clock TIME --cra-event EVENT` · `--review-coverage` · `--license` / `--activate KEY` · `--gate [ship-now|new-gaps]`

---

## In CI

The repository is also a GitHub Action. It scans the checked-out code, writes the result to the job summary and produces a SARIF 2.1.0 file. It reports only and never fails the build on findings.

```yaml
permissions:
  contents: read
  security-events: write   # only for the upload step

steps:
  - uses: actions/checkout@v4
  - id: scan
    uses: Peaky8linders/antifragile-harness@v0.21.2
  - uses: github/codeql-action/upload-sarif@v3
    with:
      sarif_file: ${{ steps.scan.outputs.sarif-file }}
```

Pin the action to a release tag or a commit in your own pipeline. Inputs: `path` (default `.`), `report` (`founder` for the short brief, `full` for scores per area), `sarif-file`, and `review-coverage` (`"true"` adds [review coverage](#review-coverage-across-repositories) for this repository; it needs `fetch-depth: 0` on `actions/checkout` because it reads commit dates). The upload step is optional: leave it out and the SARIF file stays in the workspace.

## Plans

Scanning, the founder brief, every report and all 15 MCP tools are free and open source. Three
plans differ only in what the **fix actions** do for you:

| | Free | Pro | Team |
|---|---|---|---|
| Fix plan for every gap (what, where, how to check) | ✓ | ✓ | ✓ |
| Starter files written per run | 3 | all | all |
| Real fixes applied for you, each re-scanned and rolled back unless its gap closes | – | ✓ | ✓ |
| A receipt per change, sealed into the dossier | – | – | ✓ |
| CI gate (`--gate`) that fails a build on ship-blockers or new gaps | – | – | ✓ |

- **Starter files** are new files you still have to finish: an AI-disclosure helper, an audit-log
  helper, a model card template. Each one starts with an `antifragile-harness:scaffold` line, and
  the scanner ignores it until you wire it in (or fill it in) and delete that line. A starter file
  never raises a score on its own.
- **Real fixes** edit your own configuration or code so a gap is gone: least-privilege
  `.claude/settings.json`, `.env` kept out of git, timeouts on outbound HTTP calls. On the free
  plan the fix plan shows exactly what each one would change, so you can make the edit yourself.
- **Receipts** go to `.antifragile-harness/fix-receipts.jsonl` in your project: what changed, the
  file's SHA-256 before and after, and the score on either side.

A license is a signed key that the engine checks **on your machine**. There is no activation
server, no usage reporting and no telemetry on any plan.

```bash
antifragile-scan --activate AFH1.xxxxx.yyyyy   # verify and save the key in your user config
antifragile-scan --license                      # show the plan in effect
```

In CI, set the key as the `ANTIFRAGILE_HARNESS_LICENSE` environment variable. A key is never read
from a project file, so it cannot be committed by accident.

| | Pro | Team |
|---|---|---|
| Paid monthly | €99 a month | €299 a month |
| Paid yearly | €950 a year | €2,870 a year |

A key covers one organisation and any number of repositories. Keys are issued by the
maintainer: ask for one through the
[contact form](https://antifragile-ai.net/contact?topic=Scanner%20licence). The prices are
the ones published at [antifragile-ai.net/pricing](https://antifragile-ai.net/pricing).

## What the output means

- **0–29%**: clear gap · **30–59%**: partial, material gaps · **60–79%**: evidence present, needs docs · **80–100%**: broad evidence, still needs human verification.
- **Always check `is_ai_system` first.** Non-AI codebases are out of scope: no scores, just a `scope_note`.
- **Scores are not compliance verdicts.** Compliance is a legal determination (Art. 43 conformity assessment for high-risk). This is the static-analysis evidence layer underneath it.

## What it does NOT do

- **No LLM calls, no network, no telemetry.** Offline by default; only opt-in scripts (`scripts/fetch_claude_compliance.py` for Enterprise/Team users and `scripts/sync_incident_corpus.py` for maintainers) touch the network.
- **No risk-tier classification for you.** High-risk vs limited-risk (Art. 6 + Annex III) needs human judgment.
- **No legal advice.** Use alongside counsel, not instead of it.

## Cyber Resilience Act (first slice)

`/cra-scan` (CLI: `antifragile-scan ./my-app --cra --markdown`) looks at a repository against the Cyber Resilience Act, Regulation (EU) 2024/2847. It is separate from the EU AI Act scan: it has no score and changes none of the results above.

**What applies when** (Art. 71(2)):

- **Live since 11 September 2026: Art. 14 reporting.** A manufacturer reports an actively exploited vulnerability in its product, or a severe incident affecting the product's security: an early warning within 24 hours of becoming aware, a notification within 72 hours, then a final report (14 days after a corrective or mitigating measure is available for a vulnerability; one month after the incident notification for a severe incident). Reports go to the coordinator CSIRT and ENISA through the single reporting platform.
- **From 11 December 2027: everything else**, including the vulnerability handling requirements of Annex I Part II and the Annex VII technical documentation.

**What the slice does:**

- **Scope first.** It decides from repository signals whether the project looks like a product with digital elements (a declared entry point, an extension manifest, a release or publish step, an update mechanism) and records the reasoning and the evidence paths. A package manifest or a network listener alone does not decide it. A repository that does not look like a product gets an empty report, never a score.
- **Two checks**, each with a stable id, a citation and the file found or the artefact missing: `cra-cvd-policy` (a disclosure policy with a reporting contact in `SECURITY.md` or `security.txt`, Annex I Part II(5) and (6)) and `cra-sbom` (a CycloneDX or SPDX SBOM, Annex I Part II(1)).
- **An Art. 14 clock.** `antifragile-scan --cra-clock 2026-11-03T09:30:00+01:00 --cra-event actively_exploited_vulnerability --markdown` prints the 24-hour and 72-hour deadlines and the final-report rule; add `--cra-measure-available-at TIME` or, for `--cra-event severe_incident`, `--cra-notification-submitted-at TIME` to date the final report. It only calculates. It does not file a notification or record that one was made.

**What it does not do yet:** security-update and support-period checks, the Annex VII documentation pack, drafting a notification for the reporting platform, a CRA report or dossier, and a crosswalk to other frameworks. It never says a product is compliant or certified, and the scope step is a repository heuristic: whether the CRA applies to you also depends on facts a repository cannot show (Art. 2, Art. 3(22)). Use it with counsel.

## Is it safe to open this repository with a coding agent?

`/agent-security` (MCP: `check_agent_security`; CLI: `antifragile-scan ~/code --agent-security --markdown`) checks one checkout, or every git checkout directly under a folder, for what opening it with a coding agent could run. It works for any product, with or without AI, and is separate from the EU AI Act scan: it has no score and changes none of its results.

In 2026 several worms spread through coding agents by committing the same start-up command into the settings of four agents at once, so that opening a cloned repository ran the attacker's program. The check reads the files Claude Code, Gemini CLI, Antigravity, Codex, Cursor and Grok Build, GitHub Copilot and VS Code act on: agent folders (`.claude/`, `.gemini/`, `.agents/`, `.codex/`, `.cursor/`, `.grok/`, `.vscode/`), instruction files (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, rules, skills), MCP configuration, `.github/workflows` and package manager settings.

- **Fix now:** a hook, folder-open task or setup command that runs a downloaded, misplaced or unreadable program; an instruction to run something and keep it from the user; invisible characters in agent files; committed settings that switch off approval prompts, redirect the connection to the AI provider or load extra code into every command; committed keys; a CI agent anyone can start while it holds a shell, a write token or other secrets; a workflow that runs code from an outside pull request or pastes issue text into a shell command; action versions with a published security problem.
- **Next steps:** MCP servers without a fixed version, programs bundled inside a skill folder, switched-off package manager protections, third-party actions pinned by tag next to secrets, lock files without a waiting period for new releases.
- **Worth one look:** ordinary start-up commands, other AI gateways, and files the check could not read.
- **Not checked, on every run:** other branches, settings in your home folder, settings on the code host, what a remote MCP server does today, and the product's own code.

It reads files only. It starts nothing it reads, and names any file it could not read. Text from a scanned file appears in the report only as a file path or a short name without spaces, so a planted sentence is never read back to the agent reading the report. Settings a repository cannot change for you (Gemini CLI's folder trust, for example) are not reported. The `coding-agent-security` skill has safe defaults per agent and what to do after a hit.

## How bad would it be if somebody hijacked your agent?

`/agent-risk` (MCP: `agent_risk_worksheet`; CLI: `antifragile-scan ./my-app --agent-risk --markdown`) prepares a worksheet for [OWASP AIVSS 1.0](https://aivss.owasp.org/), published on 22 December 2026. AIVSS takes the CVSS score of a weakness and raises it when a model decides what runs next: how far, depends on who can steer the agent, what it remembers, which other agents act on it, whether it can cheat its own checks, and how free its tools are.

The worksheet does the part that code can answer. For Python, TypeScript and JavaScript it lists every way into an agent (a route, a bot, a command, a job), follows the calls to it, and names a value only where a line shows it:

```
1. `POST /chat`, `app/api.py:6`, Effect Class A1 to A2
   `AIVSS:1.0/LC:D/CP:X/AP:X/RH:X/ES:X`
   - Who can steer it, LC:D. Text from a request goes to this agent, which picks the tools. `app/api.py:7`
```

- **Everything else is a question**, asked once: "Does anything this agent writes come back in a later turn or session?" The `agent-risk-rating` skill goes through them with you.
- **A range, never a rating.** An open question counts as the worst it could be. OWASP asks for a person to confirm the values before a score is published, and the CVSS vector belongs to a weakness, so you write that part.
- **Files for OWASP's calculator.** `--agent-risk-drafts FOLDER` writes one per path in OWASP's input format. A file that is already there is kept, so your answers are never overwritten.
- **No agent, no rating.** If a model only writes text and nothing it says picks the next step, the worksheet says that AIVSS does not apply, and why. Something that looks like an agent but cannot be followed is always named, never passed over.

**What it does not do:** find the weakness, see tools or prompts set in a dashboard, or prove that something is absent. It reads names and calls, not every flow of data: an agent that a dependency container builds can show up without its route. It is separate from the EU AI Act scan and changes none of its results. This project is not affiliated with OWASP.

## Review coverage across repositories

`antifragile-scan ~/code --review-coverage --markdown` reads every git checkout at or directly under a folder and reports, on one page, how many run an agent review on pull requests and how many keep a current threat model. It is separate from the EU AI Act scan and changes none of its results.

The metric comes from Anthropic's article [Seven security projects for defenders to start now](https://claude.com/resources/articles/seven-security-projects-defenders-start-now) (18 December 2026): "the share of repositories with a required agent review and a current threat model". This project is not affiliated with Anthropic.

- **Agent review.** A workflow in the repository's own `.github/workflows` that runs a known review action on pull requests: the Claude Security plugin, the Claude Code security review action, the Claude Code action or Qodo PR-Agent. A commented-out step does not count, and neither does a workflow that never sees a pull request. A reviewer's config file (`.coderabbit.yaml`, `.pr_agent.toml`) is shown but never counted, because it does not show that the app is installed.
- **Threat model.** A `THREAT_MODEL.md` or `threat-model.md` at the root or under `docs/`, `security/`, `.github/`, `.claude/` or `.claude-security/`. It is current when its last commit is no more than 90 days behind the repository's latest change; set the window with `--threat-model-max-age DAYS`.
- **A dated baseline.** Every run carries the time it was measured. Save the JSON, then pass it back with `--review-coverage-previous FILE` to list what changed since, repository by repository.

It reads files and local git history only.

**What it does not check:** whether the review is *required* before a merge (that lives in the host's branch rules, which a checkout does not contain), whether an app-based reviewer is active, whether the threat model was updated alongside each change that affects it, and what the review finds. Two checkouts of the same repository under one folder are counted twice.

## Feedback and exceptions

- **A finding doesn't apply to your project?** Mark it not applicable, with a reason, in
  `.antifragile-harness.toml` at your project root. It leaves the scores and the founder brief,
  but stays on record: the brief, `--markdown` and the release dossier list every exception
  with its reason, and nothing else about the scan changes.

  ```toml
  [[suppress]]
  title = "AI-interaction disclosure"  # text the finding title contains
  path = "app.py"                      # optional: a file, a glob like "src/legacy/*", or a folder like "vendor/"
  reason = "The disclosure banner is rendered by our web frontend (separate repo)."
  ```

  An entry can also match on `analyzer` (for example `article_50_transparency`) or `area`
  (for example `logging`); every key you set must match, and `reason` is required.
- **Something wrong, missing or unclear?** Run `/ai-act-feedback`. It can add the exception for
  you, and drafts a GitHub issue for the maintainers. You see the full text before anything is
  sent, and it never includes your code. You can also open an
  [issue](https://github.com/Peaky8linders/antifragile-harness/issues/new/choose) directly.
  Confirmed false positives and missed gaps become benchmark cases, so each report turns into a
  regression test.

## Contributing

Contributions are the point — new analyzer patterns, new analyzers, KB updates, fixtures. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Apache-2.0. See [LICENSE](LICENSE).

## Acknowledgements

Extracted from [CodexAI](https://antifragile-ai.net). Incident grounding built on the **GenAI & Agentic AI Security Incidents** dataset by Emmanuel G. (`emmanuelgjr/genai-incidents`, CC-BY-4.0).
