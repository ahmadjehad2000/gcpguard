"""The one place where text becomes something on the screen.

Names from Google Cloud are hostile. In Textual, "[@click=...]" inside a name can become a working
button, so nothing here ever parses markup, and control characters are made visible first.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from typing import ClassVar

from textual.app import App
from textual.content import Content
from textual.scrollbar import ScrollBarRender
from textual.theme import Theme
from textual.widgets import Static

from gcpguard.model import Status
from gcpguard.palette import DARK, LIGHT, PLAIN_SIGN, SIGN, Palette
from gcpguard.safetext import clean

Part = str | tuple[str, str]  # text, or text with the name of a color role
Line = tuple[Part, ...]


@dataclass(frozen=True, slots=True)
class Signs:
    """What is drawn. With --ascii only characters that every terminal has are used."""

    plain: bool = False

    def of(self, status: Status) -> str:
        return (PLAIN_SIGN if self.plain else SIGN)[status]

    @property
    def full(self) -> str:
        return "=" if self.plain else "█"

    @property
    def fail(self) -> str:
        return "#" if self.plain else "█"

    @property
    def hatch(self) -> str:
        return "/" if self.plain else "▒"

    @property
    def light(self) -> str:
        return "." if self.plain else "░"

    @property
    def down(self) -> str:
        return "|" if self.plain else "│"

    @property
    def arrow(self) -> str:
        return "v" if self.plain else "▼"

    @property
    def cut(self) -> str:
        return "-X-" if self.plain else "✂"

    @property
    def pointer(self) -> str:
        return ">" if self.plain else "▌"

    def spark(self, values: Sequence[int]) -> str:
        steps = "_.-=^" if self.plain else "▁▂▃▄▅▆▇█"
        return "".join(steps[min(len(steps) - 1, max(0, v) * len(steps) // 101)] for v in values)


class PlainScrollBar(ScrollBarRender):
    """A scroll bar of colored blanks, for terminals without block characters."""

    VERTICAL_BARS: ClassVar[list[str]] = [" "] * 8
    HORIZONTAL_BARS: ClassVar[list[str]] = [" "] * 8


def _theme(name: str, colors: Palette, *, dark: bool) -> Theme:
    return Theme(
        name=name, dark=dark, primary=colors.focus, secondary=colors.muted, accent=colors.focus,
        foreground=colors.text, background=colors.background, surface=colors.panel,
        panel=colors.panel, error=colors.fail, warning=colors.unknown, success=colors.passed,
        variables={
            "line": colors.line, "quiet": colors.muted, "footer-background": colors.panel,
            "footer-key-foreground": colors.focus, "footer-description-foreground": colors.muted,
            "border": colors.focus, "border-blurred": colors.line,
            "scrollbar": colors.line, "scrollbar-background": colors.background,
            "scrollbar-hover": colors.muted, "scrollbar-active": colors.focus,
            "input-selection-background": f"{colors.focus} 35%",
        },
    )  # fmt: skip


THEMES = (_theme("gcpguard-dark", DARK, dark=True), _theme("gcpguard-light", LIGHT, dark=False))
_PALETTES = {"gcpguard-dark": DARK, "gcpguard-light": LIGHT}


def palette(app: App[object]) -> Palette:
    return _PALETTES.get(app.theme, DARK)


def style_of(role: str, colors: Palette) -> str:
    """Color roles are ours alone. An unknown role is a mistake in our code."""
    return {
        "": colors.text,
        "bold": f"bold {colors.text}",
        "quiet": colors.muted,
        "focus": colors.focus,
        "fail": colors.fail,
        "failbold": f"bold {colors.fail}",
        "unknown": colors.unknown,
        "pass": colors.passed,
        "line": colors.line,
    }[role]


ROLE = {Status.FAIL: "fail", Status.UNKNOWN: "unknown", Status.PASS: "pass"}


def role_of(status: Status) -> str:
    return ROLE.get(status, "quiet")


def content(lines: Sequence[Line], colors: Palette) -> Content:
    """Lines of cleaned text with our styles. Nothing in them is read as markup."""
    parts: list[Content] = []
    for line in lines:
        pieces = [(p, "") if isinstance(p, str) else p for p in line]
        parts.append(
            Content("").join(
                Content.styled(clean(text), style_of(role, colors)) for text, role in pieces if text
            )
        )
    return Content("\n").join(parts)


class Say(Static):
    """The only widget that shows text. It redraws itself when the colors change."""

    DEFAULT_CSS = "Say { width: 1fr; height: auto; }"

    def __init__(self, *lines: Line, id: str | None = None, classes: str | None = None) -> None:
        super().__init__("", markup=False, id=id, classes=classes)
        self.lines_shown: tuple[Line, ...] = lines

    def on_mount(self) -> None:
        self.app.theme_changed_signal.subscribe(self, lambda _: self.say(*self.lines_shown))
        self.say(*self.lines_shown)

    def say(self, *lines: Line) -> None:
        self.lines_shown = lines
        self.update(content(lines, palette(self.app)))

    @property
    def plain(self) -> str:
        return "\n".join(
            "".join(p if isinstance(p, str) else p[0] for p in x) for x in self.lines_shown
        )
