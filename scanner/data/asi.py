"""OWASP Top 10 for Agentic Applications 2026: which entry a finding belongs to.

Source: https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/
(9 December 2025). Where two entries fit, the document's own table of real
incidents decides, taking the entry it lists first. Two examples: a cloned
project whose agent settings run commands is ASI04, and an agent that anyone can
call without authentication is ASI03.

A label names a kind of risk. It never raises or lowers a severity. Controls,
paperwork gaps and findings about ordinary build pipelines have none.
"""

from __future__ import annotations

ASI_NAMES: dict[str, str] = {
    "ASI01": "Agent Goal Hijack",
    "ASI02": "Tool Misuse & Exploitation",
    "ASI03": "Identity & Privilege Abuse",
    "ASI04": "Agentic Supply Chain Vulnerabilities",
    "ASI05": "Unexpected Code Execution",
    "ASI06": "Memory & Context Poisoning",
    "ASI07": "Insecure Inter-Agent Communication",
    "ASI08": "Cascading Failures",
    "ASI09": "Human-Agent Trust Exploitation",
    "ASI10": "Rogue Agents",
}

# About an agent, its tools or its settings wherever they occur.
_AGENT_FINDINGS: dict[str, str] = {
    # Attacker text that reaches the agent and changes what it does
    "cas-covert-instruction": "ASI01",
    "cas-hidden-text": "ASI01",
    "cas-ci-open-agent": "ASI01",
    "lt-trifecta-violation": "ASI01",
    # A tool the agent may use, used without a limit or a question
    "mcp-tool-ssrf": "ASI02",
    "cas-approvals-off": "ASI02",
    "ccs-overprivileged-permissions": "ASI02",
    # Credentials and who may call whom
    "cas-committed-credential": "ASI03",
    "mcp-hardcoded-env-secret": "ASI03",
    "mcp-server-no-auth": "ASI03",
    # Tools, servers and agent settings that come from somebody else
    "mcp-unpinned-server": "ASI04",
    "mcp-tool-poisoning": "ASI04",
    "cas-mcp-unpinned": "ASI04",
    "cas-autorun-program": "ASI04",
    "cas-bundled-program": "ASI04",
    "cas-endpoint-redirect": "ASI04",
    "cas-loader-env": "ASI04",
    "ccs-unsafe-hook-command": "ASI04",
    "ccs-unrestricted-mcp-autoapprove": "ASI04",
    "pm-open-exec": "ASI05",
}

# Any AI feature, or any app with a login, can have these. They are an agentic risk
# only in a project that runs an agent. An id that ends in `-` covers all that start so.
_WITH_AN_AGENT: dict[str, str] = {
    "ar-no-prompt-guards": "ASI01",
    "pm-prompt-as-control": "ASI02",
    "pm-overgrant-": "ASI02",
    "pm-long-lived-cred": "ASI03",
    "pm-no-actor-kind": "ASI03",
    "ho-none": "ASI09",
    "rd-behavior-no-baseline": "ASI10",
}

# (one agent, several that work together). The document lists a loop of paid calls and
# unchecked output passed to a tool under ASI02, and keeps ASI08 for a fault that
# spreads across agents.
_BY_NUMBER_OF_AGENTS: dict[str, tuple[str, str]] = {
    "ac-no-validation": ("ASI02", "ASI08"),
    "ac-missing-validation": ("ASI02", "ASI08"),
    "ac-no-depth-limit": ("ASI02", "ASI08"),
    "ac-unbounded-subagent-loop": ("ASI02", "ASI08"),
    "ac-silent-failure": ("", "ASI08"),
    "ac-mas-emergence-no-monitor": ("", "ASI10"),
}


def asi_for_finding(finding_id: str, agents: str = "") -> str:
    """The OWASP entry for a finding id, such as ``"ASI04"``; empty when it is about no agent.

    ``agents`` is what the project runs: ``"one"``, ``"several"`` that work
    together, or ``""`` for none (see ``agent_cascade``).
    """
    if finding_id in _AGENT_FINDINGS:
        return _AGENT_FINDINGS[finding_id]
    if not agents:
        return ""
    if finding_id in _BY_NUMBER_OF_AGENTS:
        return _BY_NUMBER_OF_AGENTS[finding_id][agents == "several"]
    return next(
        (asi for known, asi in _WITH_AN_AGENT.items()
         if finding_id == known or (known.endswith("-") and finding_id.startswith(known))),
        "",
    )


def asi_label(asi: str) -> str:
    """``"ASI04 Agentic Supply Chain Vulnerabilities"``; empty for an empty or unknown code."""
    return f"{asi} {ASI_NAMES[asi]}" if asi in ASI_NAMES else ""


__all__ = ["ASI_NAMES", "asi_for_finding", "asi_label"]
