"""The rules of OWASP AIVSS 1.0, checked against its own published examples."""

from __future__ import annotations

import itertools

import pytest

from scanner.aivss import (
    AgenticMetrics,
    aivss_value,
    band_table,
    class_range,
    effect_class,
    uplift_range,
    vector,
)


def metrics(values: str) -> AgenticMetrics:
    return AgenticMetrics(**dict(zip(("LC", "CP", "AP", "RH", "ES"), values.split(), strict=True)))


# Table 15 with its fixture vectors, then LOW-1 and NONE-1 (section 8.4)
@pytest.mark.parametrize(
    ("cvss", "values", "effect", "uplift", "aivss"),
    [
        (9.2, "D S C N M", "A1", 5, 9.7), (8.3, "I N N N M", "A1", 5, 8.7), (9.4, "M N N N M", "A0", 1, 9.4),
        (8.8, "I N N N W", "A1", 6, 8.8), (8.9, "D N N P M", "A1", 5, 8.9), (7.8, "D C N N W", "A2", 9, 9.5),
        (7.1, "I S L N W", "A2", 9, 9.5), (7.9, "I S L P W", "A2", 9, 9.5), (5.7, "D N C D N", "A2", 8, 8.9),
        (9.4, "D C L D W", "A2", 10, 10.0),
        (2.1, "D S L N M", "A2", 8, 7.1), (0.0, "D C L D W", "A2", 10, 0.0),
    ],
)
def test_the_published_fixtures(cvss: float, values: str, effect: str, uplift: int, aivss: float) -> None:
    m = metrics(values)
    assert (effect_class(m), uplift_range(m), aivss_value(cvss, effect)) == (effect, (uplift, uplift), aivss)


@pytest.mark.parametrize(
    ("values", "effect", "low_high"),
    [
        ("N N N X W", "AX", ("A0", "A1")),  # AX-1
        ("N N L X N", "A2", ("A2", "A2")),  # firm although RH is open, section 6.9
        ("D N N X M", "A1", ("A1", "A2")),
        ("X X X X X", "AX", ("A0", "A2")),
        ("M N N P N", "A0", ("A0", "A0")),
    ],
)
def test_open_metrics_give_a_range(values: str, effect: str, low_high: tuple[str, str]) -> None:
    assert (effect_class(metrics(values)), class_range(metrics(values))) == (effect, low_high)


def test_open_uplift_is_a_range() -> None:
    assert uplift_range(metrics("N N N X W")) == (2, 6)  # AX-1
    assert uplift_range(metrics("I N N X M")) == (5, 9)  # EchoLeak, section 8.3
    assert uplift_range(metrics("D C N X W")) == (9, 10)  # section 8.1


@pytest.mark.parametrize("score", [-0.1, 10.1, float("nan"), float("inf")])
def test_a_score_outside_cvss_is_refused(score: float) -> None:
    with pytest.raises(ValueError, match="0.0 to 10.0"):
        aivss_value(score, "A1")


def test_an_unknown_class_is_refused() -> None:
    with pytest.raises(ValueError, match="A0, A1, A2 or AX"):
        aivss_value(5.0, "A3")


def test_a_higher_class_is_never_a_lower_value() -> None:
    for tenth in range(101):
        a0, a1, a2 = (aivss_value(tenth / 10, c) for c in ("A0", "A1", "A2"))
        assert tenth / 10 == a0 <= a1 <= a2 <= 10.0
        assert aivss_value(tenth / 10, "AX") == a0


def test_the_bands_are_first_s() -> None:
    assert [aivss_value(s, "A1") for s in (0.1, 3.9, 4.0, 6.9, 7.0, 8.9, 9.0, 9.8)] == [5.5, 5.5, 7.5, 7.5, 8.7, 8.9, 9.7, 9.8]
    assert [(r.band, r.low, r.high) for r in band_table(metrics("D X X X X"))] == [
        ("Low (0.1 to 3.9)", 5.5, 7.1), ("Medium (4.0 to 6.9)", 7.5, 8.9), ("High (7.0 to 8.9)", 8.7, 9.5), ("Critical (9.0 to 10.0)", 9.7, 10.0),
    ]


def test_a_class_without_uplift_keeps_the_cvss_score() -> None:
    assert [(r.low, r.high) for r in band_table(metrics("N N N X N"))] == [(None, 5.5), (None, 7.5), (None, 8.7), (None, 9.7)]
    assert [(r.low, r.high) for r in band_table(metrics("N N N N N"))] == [(None, None)] * 4


def test_the_vector_has_all_five_in_order() -> None:
    assert vector(metrics("D C N N W")) == "AIVSS:1.0/LC:D/CP:C/AP:N/RH:N/ES:W"
    assert vector(AgenticMetrics()) == "AIVSS:1.0/LC:X/CP:X/AP:X/RH:X/ES:X"


def test_every_combination_has_an_answer_inside_its_own_range() -> None:
    order = ["A0", "A1", "A2"]
    for values in itertools.product("DIMNX", "CSNX", "LCNX", "DPNX", "WMNX"):
        m = metrics(" ".join(values))
        low, high = class_range(m)
        assert order.index(low) <= order.index(high)
        assert effect_class(m) == "AX" or low == effect_class(m), "a known A1 or A2 is the observed minimum"
        assert 0 <= uplift_range(m)[0] <= uplift_range(m)[1] <= 10
        if "X" not in values:
            assert low == high == effect_class(m) and len(set(uplift_range(m))) == 1


def test_a_value_that_does_not_exist_is_refused() -> None:
    with pytest.raises(ValueError):
        AgenticMetrics(LC="Z")
