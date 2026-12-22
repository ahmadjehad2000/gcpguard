import unicodedata

from hypothesis import given
from hypothesis import strategies as st

from gcpguard.safetext import clean, shorten


@given(st.text())
def test_clean_text_has_no_invisible_or_control_characters(text: str) -> None:
    for char in clean(text):
        assert char in "\u200c\u200d" or unicodedata.category(char) not in {
            "Cc",
            "Cf",
            "Cs",
            "Zl",
            "Zp",
        }


def test_escapes_are_visible_not_silent() -> None:
    assert clean("a\x1b[31mb") == "a\\x1b[31mb"
    assert clean("one\ntwo") == "one\\x0atwo"
    assert clean("safe\u202egnp.exe") == "safe\\u202egnp.exe"


def test_other_languages_are_unchanged() -> None:
    for text in ("مشروع الإنتاج", "می\u200cخواهم", "日本語", "café"):
        assert clean(text) == text


@given(st.text(max_size=2000), st.integers(min_value=5, max_value=200))
def test_shorten_respects_the_limit(text: str, limit: int) -> None:
    assert len(shorten(text, limit)) <= limit


def test_shorten_keeps_both_ends() -> None:
    assert shorten("a" * 900 + "END", 21) == "a" * 10 + "…" + "a" * 7 + "END"
    assert shorten("short", 21) == "short"
