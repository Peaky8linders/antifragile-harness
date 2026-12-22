"""The tables of OWASP AIVSS 1.0 (Agentic AI Vulnerability Scoring System).

Source: https://aivss.owasp.org/, "Version 1.0", published 22 December 2026,
sections 6.6 to 6.8. OWASP calls the cells baseline settings that independent
raters will calibrate (section 9.4), so they may change in a later version.
Every report therefore names the version it used.
"""

from __future__ import annotations

NAME = "OWASP AIVSS"
VERSION = "1.0"
PUBLISHED = "2026-12-22"
SOURCE = "https://aivss.owasp.org/"
CALCULATOR = "https://aivss.owasp.org/calculator/"

# Allowed values per metric in vector order, the most severe first; X (insufficient evidence) is always allowed.
METRIC_VALUES: dict[str, str] = {"LC": "DIMN", "CP": "CSN", "AP": "LCN", "RH": "DPN", "ES": "WMN"}

# Table 11: Agentic Uplift, by class (A2 with demonstrated reward hacking apart) and ES
UPLIFT: dict[str, dict[str, int]] = {
    "A0": {"N": 0, "M": 1, "W": 2},
    "A1": {"N": 3, "M": 5, "W": 6},
    "A2": {"N": 7, "M": 8, "W": 9},
    "A2 with RH:D": {"N": 8, "M": 9, "W": 10},
}

# Table 12: FIRST's CVSS bands (name, lowest score) with the A1 and the A2 cell. A0 keeps the CVSS score.
BANDS: tuple[tuple[str, float, float, float], ...] = (
    ("Low (0.1 to 3.9)", 0.1, 5.5, 7.1),
    ("Medium (4.0 to 6.9)", 4.0, 7.5, 8.9),
    ("High (7.0 to 8.9)", 7.0, 8.7, 9.5),
    ("Critical (9.0 to 10.0)", 9.0, 9.7, 10.0),
)
