---
name: ai-act-scan-fix
description: "Plans a fix for every compliance gap and shows it before changing anything. Writes starter files; with a Pro license, applies and verifies real fixes."
argument-hint: "[path] [--top N] [--startup]"
---

# /ai-act-scan-fix

Turn the gaps into small, reviewable fixes. Always show the plan before editing anything.

1. Get the plan for `$1` (default: the current folder) with the `remediation_loop` MCP tool (`apply=false`; `profile="startup"` unless the user wants the regulatory order) or `uvx --system-certs --python ">=3.14" --from "${CLAUDE_PLUGIN_ROOT}" antifragile-scan "$1" --fix --startup`. To measure progress later, first run `uvx --system-certs --python ">=3.14" --from "${CLAUDE_PLUGIN_ROOT}" antifragile-scan "$1" --save-baseline`. If the project is not an AI system, stop: there is nothing to fix, and writing compliance "evidence" into a non-AI project would be fabricated.
2. Present the plan in three groups, each item with its status:
   - **Real fixes** close a gap for good: least-privilege `.claude/settings.json`, `.env` kept out of git, timeouts on outbound HTTP calls. Applying them automatically needs a Pro license. On the free plan, show what each one changes (`change_summary`) and offer to make the same edit by hand in this session.
   - **Starter files** are new files the team still has to finish: an AI-disclosure helper, an audit-log helper, a model card template. The free plan writes three per run. A starter file is not evidence and moves no score until it is finished.
   - **Fixes to make by hand** (`by_hand`) are the remaining gaps, which no automatic fix covers: ship-blockers first, each with where it is and what to do. Offer to make these edits in this session, one at a time, and scan again after each.
   If reading the cited code shows a gap is a false positive, skip it and say why (`/ai-act-feedback` can mark it not applicable).
3. Ask `apply / skip / edit / quit` before touching files. On apply, call `remediation_loop` with `apply=true` (or add `--apply`). Report what was applied and verified, what was rolled back and why, and which starter files were written.
4. Then do the real work in this session, one fix at a time as `[i/N] <PR title>` with: what is missing (one plain sentence), the article, where (file:line), a minimal diff, and how a re-scan will confirm it. This covers every starter file just written and every gap without a deterministic fix (no AI notice shown to users, no input validation, no rate limiting). A starter file counts once the product uses it: wire it in, or replace every `<FILL IN: ...>` line with the user's own facts, then delete its first line, the `antifragile-harness:scaffold` marker. Never delete the marker from a file that is not finished, and never invent the facts.
5. After each fix, re-scan (`uvx --system-certs --python ">=3.14" --from "${CLAUDE_PLUGIN_ROOT}" antifragile-scan "$1" --diff-baseline` if a baseline exists) and report the score change and any regression. "Apply all" still means one fix at a time with a re-scan in between.

Evidence the scanner accepts, so aim fixes at these:

| Area | Accepted evidence |
|---|---|
| Logging (Art. 12) | `structlog` / `logging.getLogger()` with correlation IDs, or MLflow tracking |
| Human oversight (Art. 14) | an approval gate, confidence threshold or human-in-the-loop step before consequential actions |
| Transparency (Art. 50) | a visible "you are talking to an AI" notice in product code; machine-readable marking (C2PA, watermark) on generated media |
| Security (Art. 15) | auth, rate limiting, and input validation (pydantic, zod, ...) on AI-serving endpoints |
| Tool governance (MCP) | host allowlist, per-tool scopes, pinned server versions in `.mcp.json` |
| Claude Code access | least-privilege `.claude/settings.json` that denies `.env`, keys and destructive shell commands |
| Documentation | `MODEL_CARD.md` / `DATA_CARD.md` with every placeholder replaced by facts only the user knows |

Plans: the fix plan and three starter files per run are free. A Pro license applies real fixes (each backed up, re-scanned and rolled back unless its gap closes) and writes every starter file; a Team license also keeps a receipt per change in `.antifragile-harness/fix-receipts.jsonl`, which `/ai-act-dossier` seals. `uvx --system-certs --python ">=3.14" --from "${CLAUDE_PLUGIN_ROOT}" antifragile-scan --license` shows the plan in effect; licenses are checked on this machine, with no network call.

If `uvx --system-certs --python ">=3.14" --from "${CLAUDE_PLUGIN_ROOT}" antifragile-scan --settings` shows `mode: assisted`, you may design fixes for gaps without a standard pattern; with `auto_apply: true` you may apply an approved plan without asking per fix.

Never invent facts in compliance documents, never commit without the user's approval, and always ask before touching auth, secrets or database migrations.
