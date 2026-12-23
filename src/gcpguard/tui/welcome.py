"""The first screen for somebody who has never used gcpguard."""

import shutil
import tempfile
from importlib import resources
from pathlib import Path
from typing import ClassVar

from textual import on
from textual.app import ComposeResult
from textual.binding import Binding, BindingType
from textual.containers import Vertical
from textual.screen import Screen

from gcpguard import leaving
from gcpguard.library import Library
from gcpguard.tui.keys import Hint, KeyBar
from gcpguard.tui.look import Line, Say
from gcpguard.tui.rows import Rows
from gcpguard.tui.windows import Once

CHOICES: tuple[tuple[str, str, str], ...] = (
    ("scan", "Scan my Google Cloud", "about 3 minutes for one project"),
    ("example", "Look at an example first", "an invented company, no sign-in"),
    ("quit", "Quit", ""),
)


class Welcome(Once, Screen[str]):
    """Returns what the person wants to do."""

    DEFAULT_CSS = """
    Welcome { align: center middle; }
    Welcome > .box { width: 80; max-width: 100%; height: auto; padding: 0 2; }
    Welcome Rows { height: 3; margin: 1 0; background: $background; }
    """
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("escape", "leave", "Later"),
        Binding("q", "choose('quit')", "Quit"),
    ]

    def compose(self) -> ComposeResult:
        with Vertical(classes="box"):
            yield Say(
                (("(o>", "unknown"), ("  gcpguard", "bold")), (),
                (("See who can take over your Google Cloud, and what a scan could not see.",
                  "bold"),),
            )  # fmt: skip
            yield Rows(self._draw)
            yield Say(*self._promise())
        yield KeyBar()

    def _promise(self) -> tuple[Line, ...]:
        steps = (
            ("1  ", "You sign in with Google and choose a project."),
            ("2  ", "gcpguard reads the settings. It cannot change anything."),
            ("3  ", "You get a list of what to fix first, and a PDF."),
        )
        return (
            (("What happens", "bold"),),
            *(((number, "focus"), text) for number, text in steps),
            (),
            (
                (
                    "Everything stays on this computer. No account, no telemetry.",
                    "quiet",
                ),
            ),
        )

    def _draw(self, item: tuple[str, str, str], width: int) -> Line:
        return (f"{item[1]:28}", (item[2], "quiet"))

    def on_mount(self) -> None:
        rows = self.query_one(Rows)
        rows.show_items(CHOICES)
        rows.focus()
        self.query_one(KeyBar).show(
            [Hint("↑↓", "Move", weight=9), Hint("Enter", "Choose", "screen.pick", 9),
             Hint("Esc", "Later", "screen.leave"), Hint("q", "Quit", "screen.choose('quit')")]
        )  # fmt: skip

    @on(Rows.Chosen)
    def _chosen(self, event: Rows.Chosen) -> None:
        event.stop()
        self.dismiss(event.item[0])

    def action_pick(self) -> None:
        self.dismiss(self.query_one(Rows).current[0])

    def action_choose(self, what: str) -> None:
        self.dismiss(what)

    def action_leave(self) -> None:
        self.dismiss("")


def example_library() -> Library:
    """Scans of an invented company, in a folder that disappears with the program."""
    folder = Path(tempfile.mkdtemp(prefix="gcpguard-example-"))
    leaving.remember(folder)
    for item in resources.files("gcpguard").joinpath("example").iterdir():
        if item.name.endswith(".scan"):
            place = folder / "scans" / item.name.removesuffix(".scan")
            place.mkdir(parents=True)
            with resources.as_file(item) as path:
                shutil.copyfile(path, place / "scan.sqlite")
    return Library(folder / "scans")


def forget_example(library: Library) -> None:
    shutil.rmtree(library.folder.parent, ignore_errors=True)
