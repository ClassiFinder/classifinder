"""
Property-based tests for the scanner and redactor (Hypothesis).

The example-based suites pin specific inputs. These tests state rules that must
hold for *every* input and let Hypothesis search for a counterexample. Inputs
are built from the real positive samples in ``pattern_test_cases.py``, buried in
random text, so the engine actually produces findings to check.

Several properties are the security rules from CLAUDE.md written as code:
a finding's preview and context never carry the full secret, and redacted text
never contains a secret the scan found.

Every check here is deterministic per example; Hypothesis shrinks any failure to
a minimal input and prints it.
"""

import math
import re
from collections import Counter

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from app.engine.entropy import shannon_entropy
from app.engine.redactor import redact
from app.engine.scanner import (
    Finding,
    _dedup_overlapping_findings,
    _mask_value,
    _merge_spans,
    scan,
)
from tests.pattern_test_cases import PATTERN_TEST_CASES

# scan() runs every registered pattern, so each example costs a few ms.
# Keep the example count moderate; raise max_examples locally for a deeper search.
ENGINE = settings(
    max_examples=150,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large],
)

POSITIVES: list[str] = sorted(
    {s for case in PATTERN_TEST_CASES.values() for s in case.get("positives", [])}
)
PATTERN_IDS: list[str] = sorted(PATTERN_TEST_CASES)

# Filler that looks like the text secrets actually sit in: config, logs, prose.
_FILLER_ALPHABET = st.characters(
    codec="utf-8", exclude_categories=("Cs",), max_codepoint=0x2FF
) | st.sampled_from(list(" \n\t=:\"',;{}[]#"))
filler = st.text(alphabet=_FILLER_ALPHABET, max_size=80)

# Secrets shorter than this are not checked for "appears in full": a preview or
# context legitimately shows up to 4 leading + 4 trailing characters.
_REVEAL_LIMIT = 8


@st.composite
def documents(draw: st.DrawFn, separated: bool = False) -> str:
    """
    Random text with one to three real positive samples embedded in it.

    ``separated`` puts whitespace on both sides of every sample. Without it a
    sample can be glued to the filler or to the next sample, which tests the
    engine's boundaries but can also hide a secret from detection entirely.
    """
    ws = st.sampled_from([" ", "\n", "\t"])
    parts = [draw(filler)]
    for _ in range(draw(st.integers(min_value=1, max_value=3))):
        sample = draw(st.sampled_from(POSITIVES))
        parts.append(draw(ws) + sample + draw(ws) if separated else sample)
        parts.append(draw(filler))
    return "".join(parts)


def _secret(text: str, f: Finding) -> str:
    """The exact text a finding covers (only meaningful for plain-text findings)."""
    return text[f.span_start : f.span_end]


def _plain(findings: list[Finding]) -> list[Finding]:
    """Findings matched directly in the text, not inside a decoded base64 blob."""
    return [f for f in findings if f.encoding is None]


# --------------------------------------------------------------------------- #
# Scanner: structural invariants
# --------------------------------------------------------------------------- #


@ENGINE
@given(text=documents(), min_conf=st.floats(min_value=0.0, max_value=1.0))
def test_findings_are_well_formed(text: str, min_conf: float) -> None:
    findings = scan(text, min_confidence=min_conf)
    prev_end = -1
    for i, f in enumerate(findings, 1):
        assert 0 <= f.span_start < f.span_end <= len(text)
        assert f.span_start >= prev_end, "findings overlap or are out of order"
        prev_end = f.span_end
        assert 0.05 <= f.confidence <= 0.99
        assert f.confidence >= min_conf
        assert f.confidence == round(f.confidence, 2)
        assert f.id == f"f_{i:03d}"
        assert f.severity in {"critical", "high", "medium", "low"}


@ENGINE
@given(text=documents())
def test_scan_is_deterministic(text: str) -> None:
    assert scan(text) == scan(text)


@ENGINE
@given(text=documents())
def test_context_flag_changes_only_context(text: str) -> None:
    with_ctx = scan(text)
    without = scan(text, include_context=False)
    assert all(f.context is None for f in without)
    strip = [(f.type, f.span_start, f.span_end, f.confidence, f.value_preview) for f in with_ctx]
    assert strip == [
        (f.type, f.span_start, f.span_end, f.confidence, f.value_preview) for f in without
    ]


@ENGINE
@given(text=documents(), picks=st.lists(st.sampled_from(PATTERN_IDS), min_size=1, max_size=3))
def test_type_filter_only_returns_selected_types(text: str, picks: list[str]) -> None:
    assert {f.type for f in scan(text, types=picks, min_confidence=0.0)} <= set(picks)


# --------------------------------------------------------------------------- #
# Scanner: secrets never leave in full
# --------------------------------------------------------------------------- #


@ENGINE
@given(text=documents())
def test_value_preview_never_reveals_full_secret(text: str) -> None:
    for f in _plain(scan(text, min_confidence=0.0)):
        secret = _secret(text, f)
        assert f.value_preview == _mask_value(secret)
        if len(secret) > _REVEAL_LIMIT:
            assert secret not in f.value_preview


@ENGINE
@given(text=documents(separated=True))
def test_context_never_contains_any_found_secret(text: str) -> None:
    """Separated samples, for the reason given on the redaction leak test below."""
    findings = scan(text, min_confidence=0.0)
    secrets = [_secret(text, f) for f in _plain(findings)]
    for f in findings:
        assert f.context is not None
        for secret in secrets:
            if len(secret) > _REVEAL_LIMIT:
                assert secret not in f.context, f"{f.type} context leaks a secret"


@ENGINE
@given(
    text=documents(separated=True),
    picks=st.lists(st.sampled_from(PATTERN_IDS), min_size=1, max_size=2),
)
def test_type_filter_context_never_contains_unselected_secret(
    text: str, picks: list[str]
) -> None:
    """A `types` filter must not let a neighbouring secret of another type show in context."""
    every_secret = [_secret(text, f) for f in _plain(scan(text, min_confidence=0.0))]
    for f in scan(text, types=picks, min_confidence=0.0):
        for secret in every_secret:
            if len(secret) > _REVEAL_LIMIT:
                assert secret not in (f.context or "")


# --------------------------------------------------------------------------- #
# Redactor
# --------------------------------------------------------------------------- #

_STYLES = st.sampled_from(["label", "mask", "hash"])


@ENGINE
@given(text=documents(separated=True), style=_STYLES)
def test_redacted_text_never_contains_a_found_secret(text: str, style: str) -> None:
    """
    No secret the scan found survives redaction anywhere in the output.

    Uses separated samples: two identical tokens glued together with no
    separator (e.g. two Unleash tokens back to back) can fail a pattern's
    leading boundary, so the second copy is never detected and its value
    survives. That is a detection boundary, not a redactor fault.
    """
    findings = scan(text, min_confidence=0.0)
    redacted, _ = redact(text, findings, style=style)
    for f in _plain(findings):
        secret = _secret(text, f)
        if len(secret) > _REVEAL_LIMIT:
            assert secret not in redacted, f"{style} redaction leaks {f.type}"


@ENGINE
@given(text=documents(), style=_STYLES)
def test_redaction_preserves_text_outside_findings(text: str, style: str) -> None:
    findings = scan(text, min_confidence=0.0)
    redacted, rmap = redact(text, findings, style=style)
    assert [m["finding_id"] for m in rmap] == [f.id for f in findings]

    # Rebuild the redacted text from the original gaps plus the reported replacements.
    rebuilt, cursor = [], 0
    for f, m in zip(findings, rmap, strict=True):
        rebuilt += [text[cursor : f.span_start], m["redacted_as"]]
        cursor = f.span_end
    rebuilt.append(text[cursor:])
    assert redacted == "".join(rebuilt)

    for f, m in zip(findings, rmap, strict=True):
        replacement = m["redacted_as"]
        if style == "mask":
            secret = _secret(text, f)
            assert len(replacement) == len(secret)
            assert replacement[:4] == secret[:4] or len(secret) <= 4
            assert set(replacement[4:]) <= {"*"}
        elif style == "hash":
            assert re.fullmatch(r"\[REDACTED:sha256:[0-9a-f]{8}\]", replacement)
        else:
            assert replacement == f"[{f.type.upper()}_REDACTED]"


@given(text=st.text(max_size=200), style=_STYLES)
def test_redact_without_findings_is_identity(text: str, style: str) -> None:
    assert redact(text, [], style=style) == (text, [])


# --------------------------------------------------------------------------- #
# Helpers: masking, span merging, dedup, entropy
# --------------------------------------------------------------------------- #


@given(value=st.text(min_size=1, max_size=200))
def test_mask_value_reveals_at_most_eight_characters(value: str) -> None:
    masked = _mask_value(value)
    tail = value[-4:] if len(value) > 12 else ""
    assert masked == value[:4] + "****" + tail
    revealed = len(value[:4]) + len(tail)
    assert revealed <= 8
    if len(value) > 4:
        assert revealed < len(value), "preview shows every character"


_spans = st.lists(
    st.tuples(st.integers(0, 500), st.integers(1, 60)).map(lambda t: (t[0], t[0] + t[1])),
    max_size=30,
)


@given(spans=_spans)
def test_merge_spans_is_sorted_disjoint_and_covers_input(spans: list[tuple[int, int]]) -> None:
    merged = _merge_spans(spans)
    for (s1, e1), (s2, e2) in zip(merged, merged[1:]):
        assert e1 < s2, "merged spans touch or overlap"
    covered = {p for s, e in spans for p in range(s, e)}
    assert covered == {p for s, e in merged for p in range(s, e)}


def _finding(start: int, end: int, conf: float, provider: str) -> Finding:
    return Finding(
        id="f", type="t", type_name="T", provider=provider, severity="high",
        confidence=conf, value_preview="", span_start=start, span_end=end,
        context=None, is_likely_test_value=False, recommendation="",
        matched_pattern="t_v1",
    )


_findings = st.lists(
    st.builds(
        lambda s, n, c, g: _finding(s, s + n, c, "generic" if g else "aws"),
        st.integers(0, 300),
        st.integers(1, 40),
        st.floats(0.05, 0.99).map(lambda c: round(c, 2)),
        st.booleans(),
    ),
    max_size=25,
)


def _overlaps(a: Finding, b: Finding) -> bool:
    return a.span_start < b.span_end and b.span_start < a.span_end


@given(raw=_findings)
def test_dedup_keeps_a_maximal_non_overlapping_best_set(raw: list[Finding]) -> None:
    original = list(raw)
    kept = _dedup_overlapping_findings(list(raw))

    assert all(any(k is r for r in original) for k in kept)
    assert [k.span_start for k in kept] == sorted(k.span_start for k in kept)
    for a, b in zip(kept, kept[1:]):
        assert not _overlaps(a, b)

    rank = lambda f: (f.provider == "generic", -f.confidence, f.span_start)  # noqa: E731
    for r in original:
        if any(k is r for k in kept):
            continue
        blockers = [k for k in kept if _overlaps(k, r)]
        assert blockers, "a finding was dropped without overlapping a kept one"
        assert any(rank(k) <= rank(r) for k in blockers), "a worse finding beat a better one"


@given(s=st.text(max_size=300))
def test_entropy_bounds(s: str) -> None:
    h = shannon_entropy(s)
    assert h >= 0.0
    distinct = len(set(s))
    if distinct <= 1:
        assert h == 0.0
    else:
        assert h <= math.log2(distinct) + 1e-4


@given(s=st.text(min_size=2, max_size=100), data=st.data())
def test_entropy_ignores_order_and_repetition(s: str, data: st.DataObject) -> None:
    shuffled = "".join(data.draw(st.permutations(list(s))))
    # Summation order follows character order, so allow one rounding step.
    assert abs(shannon_entropy(shuffled) - shannon_entropy(s)) <= 1e-4
    k = data.draw(st.integers(2, 4))
    assert shannon_entropy(s * k) == shannon_entropy(s)


@given(s=st.text(min_size=2, max_size=100))
def test_entropy_matches_definition(s: str) -> None:
    n = len(s)
    expected = -sum(c / n * math.log2(c / n) for c in Counter(s).values())
    assert abs(shannon_entropy(s) - expected) <= 5e-5
