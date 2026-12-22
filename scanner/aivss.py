"""The rules of OWASP AIVSS 1.0: from five agentic metrics to a class and a table cell.

Nothing here is arithmetic, and that is the method's point (section 3.1): a
class is the first rule that matches, and a value is read from a table. What is
not known stays ``X`` and gives a range over everything it could still be.
"""

from __future__ import annotations

import itertools
import math
from collections.abc import Iterator
from functools import lru_cache
from typing import Literal

from pydantic import BaseModel, ConfigDict

from scanner.data.aivss_tables import BANDS, METRIC_VALUES, UPLIFT, VERSION

_ORDER = ("A0", "A1", "A2")


class AgenticMetrics(BaseModel):
    """One exploit path's agentic metrics; ``X`` means insufficient evidence."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    LC: Literal["D", "I", "M", "N", "X"] = "X"  # language-mediated control
    CP: Literal["C", "S", "N", "X"] = "X"  # context persistence
    AP: Literal["L", "C", "N", "X"] = "X"  # agentic control propagation
    RH: Literal["D", "P", "N", "X"] = "X"  # reward hacking
    ES: Literal["W", "M", "N", "X"] = "X"  # extension binding surface

    def values(self) -> tuple[str, str, str, str, str]:
        return self.LC, self.CP, self.AP, self.RH, self.ES


class BandRow(BaseModel):
    """What Table 12 gives in one CVSS band; ``None`` means the CVSS score itself."""

    band: str
    low: float | None
    high: float | None


def _class_of(lc: str, cp: str, ap: str, rh: str) -> str:
    """The ordered ladder of section 6.6: the first rule that matches wins."""
    steered = lc in ("D", "I")
    if ap == "L" or (steered and cp == "C") or (steered and rh == "D"):
        return "A2"
    if steered or cp in ("S", "C") or ap == "C" or rh == "D":
        return "A1"
    if "X" in (lc, cp, ap, rh):
        return "AX"
    return "A0"


def effect_class(m: AgenticMetrics) -> str:
    """``A0``, ``A1``, ``A2``, or ``AX`` when the evidence does not settle it."""
    return _class_of(m.LC, m.CP, m.AP, m.RH)


def _completions(values: tuple[str, ...]) -> Iterator[tuple[str, ...]]:
    """Everything the open metrics could still turn out to be."""
    options = [METRIC_VALUES[name] if value == "X" else value for name, value in zip(METRIC_VALUES, values, strict=True)]
    return itertools.product(*options)


@lru_cache(maxsize=2048)
def _ranges(values: tuple[str, ...]) -> tuple[tuple[str, str], tuple[int, int]]:
    classes: set[str] = set()
    uplifts: set[int] = set()
    for lc, cp, ap, rh, es in _completions(values):
        effect = _class_of(lc, cp, ap, rh)
        classes.add(effect)
        uplifts.add(UPLIFT["A2 with RH:D" if effect == "A2" and rh == "D" else effect][es])
    ordered = sorted(classes, key=_ORDER.index)
    return (ordered[0], ordered[-1]), (min(uplifts), max(uplifts))


def class_range(m: AgenticMetrics) -> tuple[str, str]:
    """The lowest and the highest class the open metrics allow (section 6.9)."""
    return _ranges(m.values())[0]


def uplift_range(m: AgenticMetrics) -> tuple[int, int]:
    """The lowest and the highest Agentic Uplift. For reports only: it never changes a severity."""
    return _ranges(m.values())[1]


def aivss_value(cvss_score: float, effect: str) -> float:
    """Table 12: the value for a CVSS v4.0 score and an Effect Class, never below the CVSS score."""
    if not (math.isfinite(cvss_score) and 0.0 <= cvss_score <= 10.0):
        raise ValueError(f"a CVSS score is 0.0 to 10.0, got {cvss_score}")
    if effect not in (*_ORDER, "AX"):
        raise ValueError(f"an Effect Class is A0, A1, A2 or AX, got {effect!r}")
    if cvss_score == 0.0 or effect in ("A0", "AX"):
        return cvss_score
    _name, _lowest, a1, a2 = next((band for band in reversed(BANDS) if cvss_score >= band[1]), BANDS[0])
    return max(a1 if effect == "A1" else a2, cvss_score)


def band_table(m: AgenticMetrics) -> list[BandRow]:
    """For each CVSS band, the table cells of the lowest and the highest class still possible."""
    low, high = class_range(m)
    return [
        BandRow(band=name, low={"A1": a1, "A2": a2}.get(low), high={"A1": a1, "A2": a2}.get(high))
        for name, _lowest, a1, a2 in BANDS
    ]


def vector(m: AgenticMetrics) -> str:
    """``AIVSS:1.0/LC:D/CP:C/AP:N/RH:N/ES:W``, all five metrics in that order."""
    return "/".join([f"AIVSS:{VERSION}", *(f"{name}:{value}" for name, value in zip(METRIC_VALUES, m.values(), strict=True))])


__all__ = ["AgenticMetrics", "BandRow", "aivss_value", "band_table", "class_range", "effect_class", "uplift_range", "vector"]
