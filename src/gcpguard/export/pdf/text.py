"""Text for the PDF. Everything goes through here, and nothing is read as markup."""

import unicodedata
from dataclasses import dataclass
from functools import cache
from importlib import resources
from typing import Any

import arabic_reshaper
from bidi.algorithm import get_display  # the package's faster function does not mirror brackets
from reportlab.lib.colors import HexColor
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import Flowable

from gcpguard.palette import LIGHT
from gcpguard.safetext import clean, shorten

SANS, SANS_BOLD = "PlexSans", "PlexSans-SemiBold"
MONO, MONO_BOLD = "PlexMono", "PlexMono-SemiBold"
ARABIC, ARABIC_BOLD = "PlexArabic", "PlexArabic-SemiBold"
_FILES = {
    SANS: "IBMPlexSans-Regular", SANS_BOLD: "IBMPlexSans-SemiBold",
    MONO: "IBMPlexMono-Regular", MONO_BOLD: "IBMPlexMono-SemiBold",
    ARABIC: "IBMPlexSansArabic-Regular", ARABIC_BOLD: "IBMPlexSansArabic-SemiBold",
}  # fmt: skip
_FALLBACK = {SANS: ARABIC, MONO: ARABIC, SANS_BOLD: ARABIC_BOLD, MONO_BOLD: ARABIC_BOLD}
_BREAK_AFTER = frozenset("/-._:@,;=")
# The full text is in the data files. Here a name must stay readable on paper.
LONGEST = 220


@dataclass(frozen=True, slots=True)
class Style:
    font: str = SANS
    size: float = 9.5
    leading: float = 13.5
    color: str = LIGHT.text


BODY = Style()
QUIET = Style(color=LIGHT.muted, size=8.5, leading=12)
STRONG = Style(SANS_BOLD)
CODE = Style(MONO, 8, 11.5)
NAME = Style(MONO, 8.2, 11.5)


@cache
def load_fonts() -> None:
    folder = resources.files("gcpguard.export") / "fonts"
    for name, file in _FILES.items():
        with resources.as_file(folder / f"{file}.ttf") as path:
            pdfmetrics.registerFont(TTFont(name, str(path)))


@cache
def _glyphs(font: str) -> dict[int, Any]:
    load_fonts()
    found: dict[int, Any] = pdfmetrics.getFont(font).face.charToGlyph
    return found


@cache
def _font_and_char(font: str, char: str) -> tuple[str, str]:
    """The first of our fonts that can show a character, or a box in its place."""
    code = ord(char)
    if code in _glyphs(font):
        return font, char
    if code in _glyphs(_FALLBACK[font]):
        return _FALLBACK[font], char
    plain = unicodedata.normalize("NFKC", char)
    if len(plain) == 1 and plain != char and ord(plain) in _glyphs(font):
        return font, plain
    return font, next(box for box in "▯□?" if ord(box) in _glyphs(font))


@cache
def _width(font: str, char: str) -> float:
    real, shown = _font_and_char(font, char)
    return float(pdfmetrics.stringWidth(shown, real, 1000)) / 1000


def width_of(text: str, style: Style) -> float:
    return sum(_width(style.font, char) for char in text) * style.size


_reshaper = arabic_reshaper.ArabicReshaper({"delete_harakat": False, "delete_tatweel": False})


def _is_rtl(char: str) -> bool:
    return unicodedata.bidirectional(char) in ("R", "AL")


def _direction(text: str) -> str:
    for char in text:
        kind = unicodedata.bidirectional(char)
        if kind in ("R", "AL"):
            return "R"
        if kind == "L":
            return "L"
    return "L"


def lay_out(text: str, style: Style, width: float) -> list[str]:
    """Break text into lines, in reading order. Names without blanks break after signs."""
    if any(map(_is_rtl, text)):
        text = _reshaper.reshape(text)
    room = max(width, style.size) / style.size
    lines, line, used = [], "", 0.0
    good = 0  # the last place where this line may be broken
    for char in text:
        wide = _width(style.font, char)
        if used + wide > room and line:
            if char == " ":
                lines.append(line)
                line, used, good = "", 0.0, 0
                continue
            cut = good if good > len(line) * 0.4 else len(line)
            lines.append(line[:cut].rstrip(" "))
            line = line[cut:].lstrip(" ")
            used = sum(_width(style.font, c) for c in line)
            good = 0
        line += char
        used += wide
        if char == " " or char in _BREAK_AFTER:
            good = len(line)
    return [*lines, line] if line or not lines else lines


def draw_line(canvas: Any, x: float, y: float, line: str, style: Style, width: float = 0) -> None:
    """Draw one line. Arabic is put into visual order and starts at the right."""
    rtl = any(map(_is_rtl, line))
    if rtl:
        direction = _direction(line)
        line = get_display(line, base_dir=direction)
        if direction == "R" and width:
            x += width - width_of(line, style)
    canvas.setFillColor(HexColor(style.color))
    run, font = "", ""
    for char in line:
        real, shown = _font_and_char(style.font, char)
        if real != font and run:
            canvas.setFont(font, style.size)
            canvas.drawString(x, y, run)
            x += pdfmetrics.stringWidth(run, font, style.size)
            run = ""
        font, run = real, run + shown
    if run:
        canvas.setFont(font, style.size)
        canvas.drawString(x, y, run)


class Text(Flowable):  # type: ignore[misc]
    """A paragraph. It can continue on the next page."""

    def __init__(
        self, text: str, style: Style = BODY, *, after: float = 0, indent: float = 0,
        longest: int = 0, keep: bool = False,
    ) -> None:  # fmt: skip
        super().__init__()
        self._text = clean(shorten(text, longest)) if longest else clean(text)
        self._style, self._indent = style, indent
        self.spaceAfter = after
        self.keepWithNext = keep
        self._lines: list[str] | None = None

    def wrap(self, width: float, height: float) -> tuple[float, float]:
        load_fonts()
        self.width = width
        if self._lines is None:
            self._lines = lay_out(self._text, self._style, width - self._indent)
        self.height = len(self._lines) * self._style.leading
        return width, self.height

    def split(self, width: float, height: float) -> list["Text"]:
        self.wrap(width, height)
        lines = self._lines or []
        fits = int(height // self._style.leading)
        if fits < 1 or fits >= len(lines):
            return [] if fits < 1 else [self]
        parts = []
        for some in (lines[:fits], lines[fits:]):
            part = Text("", self._style, after=self.spaceAfter, indent=self._indent)
            part._lines = some
            parts.append(part)
        return parts

    def draw(self) -> None:
        y = self.height - self._style.size
        for line in self._lines or ():
            draw_line(self.canv, self._indent, y, line, self._style, self.width - self._indent)
            y -= self._style.leading
