"""The bottom line: which keys work right now. The most useful ones stay when space is short."""

from collections.abc import Sequence
from dataclasses import dataclass

from rich.cells import cell_len
from rich.segment import Segment
from rich.style import Style
from textual import events
from textual.strip import Strip
from textual.widget import Widget

from gcpguard.tui.look import palette

_PLAIN = {"↑↓": "Up/Down", "←→": "Left/Right"}


@dataclass(frozen=True, slots=True)
class Hint:
    key: str
    words: str
    action: str = ""  # what a click does
    weight: int = 5  # the smallest goes first when space is short


def that_fit(hints: Sequence[Hint], width: int) -> list[Hint]:
    kept = list(hints)
    while kept and sum(cell_len(h.key) + cell_len(h.words) + 3 for h in kept) > width:
        weakest = min(range(len(kept)), key=lambda i: (kept[i].weight, i))
        del kept[weakest]
    return kept


class KeyBar(Widget):
    DEFAULT_CSS = "KeyBar { height: 1; dock: bottom; }"

    def __init__(self) -> None:
        super().__init__()
        self._hints: list[Hint] = []

    def show(self, hints: Sequence[Hint]) -> None:
        plain = self.app.signs.plain  # type: ignore[attr-defined]
        self._hints = [
            Hint(_PLAIN.get(h.key, h.key), h.words, h.action, h.weight) if plain else h
            for h in hints
        ]
        self.refresh()

    def render_line(self, y: int) -> Strip:
        colors, width = palette(self.app), self.size.width
        ground = Style(bgcolor=colors.panel)
        parts = [Segment(" ", ground)]
        for hint in that_fit(self._hints, width - 1):
            parts.append(Segment(hint.key, ground + Style(color=colors.focus, bold=True)))
            parts.append(Segment(f" {hint.words}  ", ground + Style(color=colors.muted)))
        return Strip(parts).adjust_cell_length(width, ground)

    async def on_click(self, event: events.Click) -> None:
        event.stop()
        at = 1
        for hint in that_fit(self._hints, self.size.width - 1):
            end = at + cell_len(hint.key) + cell_len(hint.words) + 3
            if at <= event.x < end and hint.action:
                await self.app.run_action(hint.action)
                return
            at = end
