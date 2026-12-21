"""
Edge cases found by mutation testing (mutmut, 2026-12-21).

Each test here exists because a deliberately broken copy of the engine
(a "mutant") passed the whole suite. The test names the behaviour it pins; the
docstring names the mutation it catches. Mutants that cannot change behaviour
(e.g. "utf-8" -> "UTF-8", or a branch no registered pattern can reach) are not
covered and need no test.

Fixture values are built by concatenation so no contiguous credential-shaped
literal sits in the repo.
"""

import base64
import hashlib

from app.engine.decoders import _try_decode
from app.engine.entropy import shannon_entropy
from app.engine.false_positives import is_known_false_positive
from app.engine.redactor import redact
from app.engine.scanner import (
    Finding,
    _context_boost,
    _extract_context,
    _mask_side,
    _mask_value,
    scan,
)

GITHUB_PAT = "ghp_" + "R7kQ2mX9vB4nL8sT1wZ6yC3dF5hJ0pA7uE2i"
AWS_SECRET_LINE = "AWS_SECRET_ACCESS_KEY=" + "Zq8vT2mL9xR4nB7kW1pY6sD3fH0jC5gA8eU2iO7t"
SECRET = "SECR" + "ETVALUE12345678"  # 19 chars, plain filler for context tests


# --------------------------------------------------------------------------- #
# Context snippets
# --------------------------------------------------------------------------- #


def test_context_has_ellipsis_only_when_text_is_cut() -> None:
    """Catches: '...' prefix/suffix dropped, changed, or its boundary moved by one."""
    masked = _mask_value(SECRET)

    cut = "x" * 41 + SECRET + "y" * 41
    assert _extract_context(cut, 41, 41 + len(SECRET)) == (
        "..." + "x" * 40 + masked + "y" * 40 + "..."
    )

    exact = "x" * 40 + SECRET + "y" * 40
    assert _extract_context(exact, 40, 40 + len(SECRET)) == "x" * 40 + masked + "y" * 40


def test_context_of_secret_at_text_start() -> None:
    """Catches: the empty before-window returning filler instead of ''."""
    text = SECRET + " tail"
    assert _extract_context(text, 0, len(SECRET)) == _mask_value(SECRET) + " tail"


def test_mask_side_masks_every_span_in_the_window() -> None:
    """Catches: the span loop skipping a span (i += 2) — a neighbour left in the clear."""
    a, b, c = "A" * 14, "B" * 14, "C" * 14
    text = f"{a} . {b} . {c}"
    spans = [(0, 14), (17, 31), (34, 48)]
    assert _mask_side(text, 0, len(text), spans) == (
        f"{_mask_value(a)} . {_mask_value(b)} . {_mask_value(c)}"
    )


def test_mask_side_masks_a_span_that_starts_before_the_window() -> None:
    """Catches: the look-back checking spans[i-2] instead of the span just before lo."""
    text = "0123456789" * 3
    spans = [(0, 3), (5, 20)]
    # Window 10..30: (5, 20) crosses into it; only its visible part (10..20) is masked.
    assert _mask_side(text, 10, 30, spans) == _mask_value(text[10:20]) + text[20:30]


def test_type_filter_gives_the_same_context_as_a_full_scan() -> None:
    """
    Catches: the filtered mask pass masking a neighbour's whole match (key name
    included) instead of just its secret group.
    """
    text = GITHUB_PAT + "\n" + AWS_SECRET_LINE
    full = next(f for f in scan(text, min_confidence=0.0) if f.type == "github_pat_classic")
    (filtered,) = scan(text, types=["github_pat_classic"], min_confidence=0.0)
    assert filtered.context == full.context
    assert "AWS_SECRET_ACCESS_KEY=" in filtered.context


# --------------------------------------------------------------------------- #
# Confidence: context boost
# --------------------------------------------------------------------------- #


def test_context_boost_window_is_fifty_characters_each_side() -> None:
    """Catches: the 50-char window widened by one on either side, or removed."""
    secret = "S" * 10
    at_edge_before = "token" + "." * 45 + secret
    past_edge_before = "token" + "." * 46 + secret
    assert _context_boost(at_edge_before, 50, 60, ["token"]) == 0.02
    assert _context_boost(past_edge_before, 51, 61, ["token"]) == 0.0

    at_edge_after = secret + "." * 45 + "token"
    past_edge_after = secret + "." * 46 + "token"
    assert _context_boost(at_edge_after, 0, 10, ["token"]) == 0.02
    assert _context_boost(past_edge_after, 0, 10, ["token"]) == 0.0

    far = "token" + "." * 200 + secret
    assert _context_boost(far, 205, 215, ["token"]) == 0.0


def test_context_boost_is_capped_at_ten_points() -> None:
    """Catches: the +0.10 cap raised or removed."""
    keywords = ["api", "key", "token", "secret", "auth", "bearer", "password"]
    text = " ".join(keywords) + " " + "S" * 10
    assert _context_boost(text, len(text) - 10, len(text), keywords) == 0.10


# --------------------------------------------------------------------------- #
# Redactor
# --------------------------------------------------------------------------- #


def _finding(start: int, end: int, type_: str = "github_pat_classic") -> Finding:
    return Finding(
        id="f_001", type=type_, type_name="", provider="github", severity="high",
        confidence=0.9, value_preview="", span_start=start, span_end=end, context=None,
        is_likely_test_value=False, recommendation="", matched_pattern=f"{type_}_v1",
    )


def test_redact_defaults_to_label_style() -> None:
    """Catches: the default `style` changed away from 'label'."""
    redacted, _ = redact("key " + GITHUB_PAT, [_finding(4, 4 + len(GITHUB_PAT))])
    assert redacted == "key [GITHUB_PAT_CLASSIC_REDACTED]"


def test_mask_redaction_of_very_short_values() -> None:
    """Catches: the <=4-char rule (fully starred) moved by one, or its fill changed."""
    assert redact("abcd", [_finding(0, 4)], style="mask")[0] == "****"
    assert redact("abcde", [_finding(0, 5)], style="mask")[0] == "abcd*"
    assert redact("ab", [_finding(0, 2)], style="mask")[0] == "**"


def test_hash_redaction_hashes_exactly_the_secret() -> None:
    """Catches: the hash taken over text before or after the span instead of the span."""
    text = "a=" + GITHUB_PAT + " b=" + GITHUB_PAT + " end"
    first = (2, 2 + len(GITHUB_PAT))
    second = (first[1] + 3, first[1] + 3 + len(GITHUB_PAT))
    _, rmap = redact(text, [_finding(*first), _finding(*second)], style="hash")

    expected = "[REDACTED:sha256:" + hashlib.sha256(GITHUB_PAT.encode()).hexdigest()[:8] + "]"
    assert [m["redacted_as"] for m in rmap] == [expected, expected]


# --------------------------------------------------------------------------- #
# False-positive filter, base64 decoder, entropy
# --------------------------------------------------------------------------- #


def test_false_positive_reasons() -> None:
    """Catches: text that cannot be UTF-8 encoded no longer flagged, or reasons changed."""
    assert is_known_false_positive("abc\ud800def") == (True, "invalid utf-8")
    assert is_known_false_positive("Zq8vT2mL9xR4nB7kW1pY") == (False, "")


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def test_decoder_minimum_decoded_length_is_ten() -> None:
    """Catches: the >=10 decoded-length floor moved by one."""
    assert _try_decode(_b64(b"abcdefghij")) == "abcdefghij"
    assert _try_decode(_b64(b"abcdefghi")) is None


def test_decoder_rejects_non_printable_output() -> None:
    """Catches: `and` -> `or`, which would accept long non-printable output."""
    assert _try_decode(_b64(b"abc\x01defghijk")) is None


def test_decoder_restores_stripped_padding() -> None:
    """Catches: padding computed modulo 5 instead of 4."""
    for raw in (b"abcdefghijk", b"abcdefghijkl", b"abcdefghijklm"):
        assert _try_decode(_b64(raw).rstrip("=")) == raw.decode()


def test_decoder_falls_back_to_url_safe_alphabet() -> None:
    """Catches: `continue` -> `break` after the standard decoder fails."""
    candidate = base64.urlsafe_b64encode(b"key??>>>value~~~xx").decode()
    assert "-" in candidate
    assert _try_decode(candidate) == "key??>>>value~~~xx"


def test_entropy_is_rounded_to_four_places() -> None:
    """Catches: rounding precision changed."""
    assert shannon_entropy("abcdefg") == 2.8074
