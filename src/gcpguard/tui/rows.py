"""A list that draws only the lines on the screen, so its length does not matter."""

import textwrap
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any, ClassVar

from rich.cells import cell_len, set_cell_size
from rich.segment import Segment
from rich.style import Style
from textual import events
from textual.binding import Binding, BindingType
from textual.geometry import Region, Size
from textual.message import Message
from textual.reactive import reactive
from textual.scroll_view import ScrollView
from textual.strip import Strip

from gcpguard.safetext import clean
from gcpguard.tui.look import Line, palette, style_of


@dataclass(frozen=True, slots=True)
class Heading:
    text: str


class Rows(ScrollView, can_focus=True):
    """Shows items through a function that turns one item into parts of text."""

    DEFAULT_CSS = """
    Rows { width: 1fr; height: 1fr; background: $surface; scrollbar-size-vertical: 1;
           scrollbar-gutter: stable; overflow-x: hidden; }
    """
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("up,k", "move(-1)", "Up", show=False),
        Binding("down,j", "move(1)", "Down", show=False),
        Binding("pageup", "page(-1)", "Page up", show=False),
        Binding("pagedown", "page(1)", "Page down", show=False),
        Binding("home", "edge(0)", "First", show=False),
        Binding("end", "edge(1)", "Last", show=False),
        Binding("enter", "choose", "Open", show=False),
        Binding("left,h", "app.pane(-1)", "Left", show=False),
        Binding("right,l", "app.pane(1)", "Right", show=False),
    ]
    cursor: reactive[int] = reactive(0)

    class _About(Message):
        def __init__(self, rows: "Rows", item: Any) -> None:
            super().__init__()
            self.rows, self.item = rows, item

        @property
        def control(self) -> "Rows":
            return self.rows

    # Neither may inherit from the other: a handler for one would also hear the other.
    class Moved(_About):
        pass

    class Chosen(_About):
        pass

    def __init__(
        self, draw: Callable[[Any, int], Line], *, empty: str = "", id: str | None = None,
        click_opens: bool = True, leave_at_ends: bool = False,
    ) -> None:  # fmt: skip
        super().__init__(id=id)
        self._leave_at_ends = leave_at_ends  # Up on the first row goes to the part above
        self._click_opens = click_opens  # otherwise a click only moves to the row
        self._draw, self._empty = draw, empty
        self._items: Sequence[Any] = ()

    # --- content

    @property
    def items(self) -> Sequence[Any]:
        return self._items

    def show_items(self, items: Sequence[Any], *, empty: str | None = None) -> None:
        self._items = items
        if empty is not None:
            self._empty = empty
        self.virtual_size = Size(0, len(items))
        self.scroll_to(0, 0, animate=False)
        first = next((i for i, item in enumerate(items) if not isinstance(item, Heading)), 0)
        if self.cursor == first:
            self._tell()
        self.cursor = first
        self.refresh()

    @property
    def current(self) -> Any:
        if 0 <= self.cursor < len(self._items):
            item = self._items[self.cursor]
            return None if isinstance(item, Heading) else item
        return None

    def _tell(self) -> None:
        self.post_message(self.Moved(self, self.current))

    def watch_cursor(self, old: int, new: int) -> None:
        above = new > 0 and new <= len(self._items) and isinstance(self._items[new - 1], Heading)
        # A heading says what its first row is about, so both are shown.
        self.scroll_to_region(Region(0, new - above, 1, 1 + above), animate=False, force=True)
        self.refresh()
        self._tell()

    # --- drawing

    def render_line(self, y: int) -> Strip:
        width = self.scrollable_content_region.width
        colors = palette(self.app)
        ground = Style(bgcolor=colors.panel)
        index = y + self.scroll_offset.y
        if index >= len(self._items):
            lines = textwrap.wrap(clean(self._empty), max(10, width - 2)) if not self._items else []
            text = lines[y] if y < len(lines) else ""
            style = Style(color=colors.muted, bgcolor=colors.panel)
            return Strip([Segment(set_cell_size(f" {text}", width), style)], width)
        item, chosen = self._items[index], index == self.cursor
        if isinstance(item, Heading):
            style = Style(color=colors.text, bgcolor=colors.background, bold=True)
            return Strip([Segment(set_cell_size(f" {clean(item.text)}", width), style)], width)
        if chosen:
            # The chosen row is marked by a sign and by its colors, never by color alone.
            ground = Style(bgcolor=colors.line if self.has_focus else colors.background)
        pointer = self.app.signs.pointer if chosen else " "  # type: ignore[attr-defined]
        sign = colors.focus if self.has_focus else colors.muted
        segments = [Segment(pointer, ground + Style(color=sign))]
        left = width - 1
        for part in self._draw(item, left):
            text, role = (part, "") if isinstance(part, str) else part
            text = clean(text)
            if left <= 0:
                break
            if cell_len(text) > left:
                text = set_cell_size(text, left)
            left -= cell_len(text)
            segments.append(Segment(text, ground + Style.parse(style_of(role, colors))))
        if left > 0:
            segments.append(Segment(" " * left, ground))
        return Strip(segments, width)

    def on_focus(self) -> None:
        self.refresh()

    def on_blur(self) -> None:
        self.refresh()

    def on_resize(self) -> None:
        self.virtual_size = Size(0, len(self._items))
        # A smaller list must not lose the chosen row.
        self.call_after_refresh(
            self.scroll_to_region, Region(0, self.cursor, 1, 1), animate=False, force=True
        )

    # --- moving

    def _step(self, start: int, way: int) -> None:
        index = max(0, min(len(self._items) - 1, start))
        while 0 <= index < len(self._items) and isinstance(self._items[index], Heading):
            index += way
        if 0 <= index < len(self._items):
            self.cursor = index

    def action_move(self, by: int) -> None:
        before = self.cursor
        self._step(self.cursor + by, by)
        if self._leave_at_ends and (self.cursor == before or not self._items):
            if by < 0:
                self.screen.focus_previous()
            else:
                self.screen.focus_next()

    def select(self, wanted: Any) -> None:
        for index, item in enumerate(self._items):
            if item is wanted or item == wanted:
                self.cursor = index
                return

    def action_page(self, way: int) -> None:
        self._step(self.cursor + way * max(1, self.size.height - 1), way)

    def action_edge(self, end: int) -> None:
        self._step(len(self._items) - 1 if end else 0, -1 if end else 1)

    def action_choose(self) -> None:
        if self.current is not None:
            self.post_message(self.Chosen(self, self.current))

    def on_click(self, event: events.Click) -> None:
        index = event.y + self.scroll_offset.y
        if 0 <= index < len(self._items) and not isinstance(self._items[index], Heading):
            self.cursor = index
            if self._click_opens or event.chain == 2:
                self.action_choose()
