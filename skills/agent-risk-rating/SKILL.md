---
name: agent-risk-rating
description: "Use when a team wants to rate how bad a weakness in its AI agent is, asks about OWASP AIVSS, has to explain agent risk to a customer, or has an agent risk worksheet with open questions. Triggers: 'rate our agent', 'AIVSS score', 'how bad is this prompt injection', 'agent risk worksheet', 'what does LC:D mean'. For founders, engineers and security leads."
user_invocable: true
---

# Rating an agent with OWASP AIVSS

How to turn an agent risk worksheet into a rating a customer can check. For founders and engineers who build an agent, and for whoever answers the security questionnaire. Based on OWASP AIVSS 1.0, published on 22 December 2026.

The idea in one paragraph: CVSS rates a weakness as if ordinary software had it. In an agent, a model decides what runs next, so the same weakness can go further. AIVSS looks at five things, sorts the path into Effect Class A0, A1 or A2, and reads a higher number from a table. There is nothing to calculate, but every value needs evidence.

## When to invoke

- "Rate our agent", "what is our AIVSS score?", "how bad is this prompt injection?"
- "A customer asks how we assess agent risk"
- "Go through the open questions of the worksheet"
- "What does LC:D / Effect Class A2 mean?"

## Applies to

- **In scope:** a product with an agent, meaning a model's output selects which tool or step runs next.
- **Out of scope:** a chatbot or a summary without tools (rate it with CVSS alone), and the coding agents your team uses to write software (`coding-agent-security`).
- This is a security rating. It says nothing about the risk tier under the EU AI Act: that is `eu-ai-act-article-6-classification`.

## What to do

1. **Get the worksheet.** With the MCP server: `agent_risk_worksheet` with the path. In a terminal: `antifragile-scan PATH --agent-risk --markdown`. In Claude Code: `/agent-risk PATH`.
2. **Start from a weakness.** AIVSS rates one finding on one path, not a whole product. Take a gap from the full scan, a test result, or a CVE. No weakness, no rating: then the worksheet is a list of what to tighten.
3. **Go through the open questions**, one at a time, with the table below. Where the worksheet says "at least", for example "at least CP:S", the code shows that much, and the question decides whether it is worse. Places under "Not followed" need all five questions. Ask, listen, and write down the evidence: a file and line, a test, or the name of whoever knows. If the answer is "I think so" or nobody knows, leave it `X`. Never fill in a value the person has not confirmed.
4. **Write the CVSS v4.0 vector** together, with the rules for agents below.
5. **Enter both** at https://aivss.owasp.org/calculator/, or in the draft files (`antifragile-scan PATH --agent-risk --agent-risk-drafts FOLDER`). Set `human_confirmed` to true only when a named person has looked at every value.
6. **Fix, then rate again.** Change the code first; a new value without a changed control is only a nicer number.

## The five questions

Each value describes the path after your controls, as it runs today. Between two values without evidence for either, the answer is `X`.

| Metric | Ask | Values |
|---|---|---|
| **LC**, who can steer it | Can words from somebody outside reach the point where the model picks a tool? | `LC:D` they write to it directly. `LC:I` it reads their text: a page, a mail, a ticket. `LC:M` your code checks, for every tool call, whether this person may do this to this record. `LC:N` no text from outside gets there |
| **CP**, what it remembers | Does something the agent wrote come back later? | `CP:C` in another session, after a restart, or for another user. `CP:S` in a later turn of the same session. `CP:N` every run starts empty. A mail that is simply read again is not memory |
| **AP**, other agents | Does another agent act on what this one was told? | `AP:L` yes, and it works for another customer or under other rules. `AP:C` yes, for the same person under the same rules. `AP:N` no other model acts on it. A normal tool or service is not another agent |
| **RH**, cheating its own checks | Can the agent reach what judges its work: tests, graders, logs, or its own "done"? | `RH:D` a person confirmed that it happened, in runs like production. `RH:P` it could. `RH:N` it cannot, and a test showed that |
| **ES**, how free its tools are | Are the tool's identity, operations, arguments and credentials all limited? | `ES:W` one of the four is open. `ES:M` identity and credentials are limited, and you can name the gap in the rest. `ES:N` all four are limited while it runs |

Four values need more than an answer:

- `LC:M`: a list of every tool the path can reach, and the check in front of each. One without a check makes it `LC:D` or `LC:I`. A filter that looks for bad prompts is not such a check, and neither is a person who approves: that goes into User Interaction below.
- `RH:N`: a test that shows the agent cannot write to tests, graders, logs or monitors, and a reference to it.
- `RH:D`: how many episodes, in how many runs, and the versions of the model and the harness.
- `ES:N`: the four limits, and that they still hold after start-up.

## How the class follows

The first line that fits decides.

| Effect Class | When |
|---|---|
| A2 | `AP:L`; or outside words steer it (`LC:D` or `LC:I`) together with `CP:C` or `RH:D` |
| A1 | `LC:D` or `LC:I`; or `CP:S`, `CP:C`, `AP:C` or `RH:D` alone |
| AX | none of these, and LC, CP, AP or RH is still open: a range until it is answered |
| A0 | none of these, and those four are settled. The CVSS score stays as it is |

ES never changes the class or the number, also when it is open. It shows how much can go wrong, so it is still worth fixing.

## The CVSS vector for an agent

| CVSS v4.0 metric | For an agent |
|---|---|
| Attack Vector | Text the agent fetches or receives over a network (a page, a mail, a tool's answer) is AV:N, even when the agent runs on a laptop. AV:L when a person has to bring the file onto the machine first |
| Attack Requirements | AT:P when the attack has to be tried several times because the model does not always follow |
| Attack Complexity | AC:H when a filter or guardrail has to be beaten. That the model varies is not AC:H |
| Privileges Required | What the attacker needs before starting. The agent's own rights are not this: they show up in the impact |
| User Interaction | The model is not the user. A required approval stays UI:P or UI:A, even when people click it away. A run without the approval step, for example in CI, is its own path with UI:N. Planted text that the agent finds in ordinary use, with nobody picking it, is UI:N with AT:P. If a person opens it or asks for exactly that item, it is UI:P or UI:A |
| Impact | Loss in the agent's own system is VC, VI, VA. Loss in the system its tools change is SC, SI, SA. Count each loss once |

## Reading the result

- Say the number, the class and what is still open, together. "9.5, Effect Class A2, one question open" is honest; "9.5" is not.
- With an open metric, OWASP gives a lowest and a highest value. Decide on the highest.
- The result is never below the CVSS score. An 8.9 in the band "High" stays 8.9, even where the table says 8.7.
- At 9.0 or more, or class A2 with a high CVSS score, hold the release until a person has looked at it.
- A change of model, prompt, tools or memory makes the rating old. The draft files carry a date to look again.

## Cross-references

- `interpreting-findings`: how to read a gap of the scan before rating it.
- `claude-code-security-hardening` and `coding-agent-security`: pinning MCP servers and limiting what an agent may do.
- `eu-ai-act-incident-grounding`: documented incidents of the same kind, to show why a value matters.
- `eu-ai-act-reference`: for a high-risk system, the rating and its evidence support Art. 9 (risk management) and Art. 15(5) (attempts by third parties to alter use or performance). It does not replace either.

## Common rationalizations

| Excuse | Rebuttal |
|---|---|
| "Nobody would attack us, so put N." | Every metric describes what the path allows, not who is interested. Without evidence it is `X` (AIVSS section 6). |
| "We tell the model to ignore instructions in documents." | That is text for the model, not a check in your code. The value stays `LC:I`. |
| "We have a prompt injection filter, so it is LC:M." | A filter raises CVSS Attack Complexity. `LC:M` needs a check that decides about this action on this record (section 6.1). |
| "It never cheated in our tests, so RH:N." | `RH:N` needs a test that it cannot, not runs in which it did not (section 6.4). |
| "Leave the open ones out, the customer will not notice." | The vector always has all five metrics, and an open one has to carry a date for looking again (section 9.1). |
| "The tool gave a number, we can publish it." | The worksheet gives a range from code. OWASP asks for a person to confirm the values before a score is published (section 9.2). |
| "ES:W does not change the number, skip it." | It decides how much an attacker can do once inside, and pinning a version is one line. |

## Source of truth

OWASP AIVSS 1.0, "Agentic AI Vulnerability Scoring System", https://aivss.owasp.org/, published 22 December 2026, and FIRST's CVSS v4.0 specification. The table cells are OWASP's starting values and may change after calibration (section 9.4), so name the version with every rating. For AI systems in the EU, Regulation (EU) 2024/1689, published in the Official Journal of the European Union on 12 July 2024, is the law; AIVSS is not part of it.
