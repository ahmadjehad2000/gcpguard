"""The colors of gcpguard. Color never carries a meaning alone: every status has its own sign."""

from dataclasses import dataclass

from gcpguard.model import Status


@dataclass(frozen=True, slots=True)
class Palette:
    background: str
    panel: str
    line: str
    text: str
    muted: str
    focus: str
    fail: str
    unknown: str
    passed: str


DARK = Palette(
    "#15181b", "#1c2024", "#3b4248", "#e8e6e1", "#a0a6aa", "#8ab8e6",
    "#ff7a50", "#e8bd4a", "#74bfb2",
)  # fmt: skip
LIGHT = Palette(
    "#f4f4f2", "#ffffff", "#b4b8ba", "#1d2023", "#565c60", "#1f5f9e",
    "#b23a0e", "#7a5600", "#1c6a5e",
)  # fmt: skip

SIGN = {
    Status.FAIL: "✖",
    Status.UNKNOWN: "▒",
    Status.PASS: "✓",
    Status.EXCEPTED: "◌",
    Status.NOT_APPLICABLE: "·",
}
PLAIN_SIGN = {
    Status.FAIL: "x",
    Status.UNKNOWN: "?",
    Status.PASS: "+",
    Status.EXCEPTED: "o",
    Status.NOT_APPLICABLE: "-",
}
WORD = {
    Status.FAIL: "failed",
    Status.UNKNOWN: "unknown",
    Status.PASS: "passed",
    Status.EXCEPTED: "accepted",
    Status.NOT_APPLICABLE: "not applicable",
}


def color_of(status: Status, palette: Palette) -> str:
    return {
        Status.FAIL: palette.fail,
        Status.UNKNOWN: palette.unknown,
        Status.PASS: palette.passed,
    }.get(status, palette.muted)
