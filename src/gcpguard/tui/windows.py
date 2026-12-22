"""Windows on top of the pages."""

import os
import shutil
import subprocess
import sys
from collections import Counter, deque
from datetime import date, timedelta
from pathlib import Path
from typing import Any, ClassVar

from textual import on
from textual.app import ComposeResult
from textual.binding import Binding, BindingType
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen, Screen
from textual.widgets import Button, Checkbox, Input

from gcpguard.export.bundle import Saved
from gcpguard.export.data import title
from gcpguard.model import Result
from gcpguard.review.lines import FileMistake
from gcpguard.tui.look import Line, Say
from gcpguard.tui.rows import Rows


def open_outside(path: Path) -> bool:
    """Open one of our own files with the program that the person chose for it."""
    try:
        if sys.platform == "win32":
            os.startfile(path)  # noqa: S606 - our own report, by its full path
            return True
        opener = "open" if sys.platform == "darwin" else shutil.which("xdg-open")
        if not opener:
            return False
        subprocess.Popen(  # noqa: S603 - argument list, never a shell
            [opener, str(path)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, start_new_session=True,
        )  # fmt: skip
    except OSError:
        return False
    return True


class Window(ModalScreen[Any]):
    DEFAULT_CSS = """
    Window { align: center middle; background: $background 70%; }
    Window > .box { width: 84; max-width: 96%; height: auto; max-height: 92%; background: $surface;
                    border: solid $line; padding: 1 2; }
    Window .buttons { height: auto; margin-top: 1; }
    Window Button { margin-right: 2; min-width: 10; height: 3; border: solid $line;
                    background: $background; color: $foreground; }
    Window Button:focus, Window Button:hover { border: solid $primary; background: $line; }
    Window Input { height: 1; border: none; background: $background; margin-bottom: 1;
                   padding: 0 1; }
    Window Input:focus { background: $line; }
    Window Checkbox { border: none; background: $surface; padding: 0; height: 1; }
    """
    BINDINGS: ClassVar[list[BindingType]] = [Binding("escape", "close", "Close")]

    def on_mount(self) -> None:
        self.set_class(self.app.signs.plain, "ascii")  # type: ignore[attr-defined]

    def action_close(self) -> None:
        self.dismiss(None)


class ReportSaved(Window):
    def __init__(self, saved: Saved) -> None:
        super().__init__()
        self.saved = saved

    def compose(self) -> ComposeResult:
        lines: list[Line] = [(("Report saved", "bold"),), (), (str(self.saved.folder),)]
        lines += [((f"Problem: {problem}", "unknown"),) for problem in self.saved.problems]
        with Vertical(classes="box"):
            yield Say(*lines)
            with Horizontal(classes="buttons"):
                yield Button("Open PDF", id="pdf", disabled="report.pdf" not in self.saved.files)
                yield Button("Open folder", id="folder")
                yield Button("Close", id="close")

    @on(Button.Pressed)
    def _pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "close":
            self.dismiss(None)
            return
        target = self.saved.folder / "report.pdf" if event.button.id == "pdf" else self.saved.folder
        if not open_outside(target):
            self.app.notify(f"Open it yourself: {target}", markup=False, severity="warning")


class AcceptRisk(Window):
    """Asks for a reason, an owner and an end. Returns them, or nothing."""

    def __init__(self, result: Result, today: date) -> None:
        super().__init__()
        self._result, self._today = result, today

    def compose(self) -> ComposeResult:
        with Vertical(classes="box"):
            yield Say(
                (("Accept this risk", "bold"),), (), (title(self._result),),
                ((self._result.resource.name, "quiet"),), (),
                ("The failure stays visible as accepted, and returns on the end date.",), (),
            )  # fmt: skip
            yield Say(("Reason",))
            yield Input(id="reason", max_length=500)
            yield Say(("Owner, for example an email address",))
            yield Input(id="owner", max_length=200)
            yield Say(("Ends on, at most 365 days from now",))
            yield Input((self._today + timedelta(days=90)).isoformat(), id="expires", max_length=10)
            yield Say(id="mistake")
            with Horizontal(classes="buttons"):
                yield Button("Accept", id="accept")
                yield Button("Cancel", id="cancel")

    def _value(self, name: str) -> str:
        return self.query_one(f"#{name}", Input).value.strip()

    @on(Input.Submitted)
    def _next(self) -> None:
        self.focus_next()

    @on(Button.Pressed)
    def _pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "cancel":
            self.dismiss(None)
            return
        try:
            expires = date.fromisoformat(self._value("expires"))
            if not self._value("reason") or not self._value("owner"):
                raise FileMistake("Give a reason and an owner.")
            if not self._today < expires <= self._today + timedelta(days=365):
                raise FileMistake("The end must be between tomorrow and 365 days from now.")
        except FileMistake as mistake:
            self.query_one("#mistake", Say).say(((str(mistake), "fail"),))
        except ValueError:
            self.query_one("#mistake", Say).say((("Write the date like 2027-06-30.", "fail"),))
        else:
            self.dismiss((self._value("reason"), self._value("owner"), expires))


class NewScan(Window):
    def __init__(self, scope: str, account: str, *, prowler: bool) -> None:
        super().__init__()
        self._scope, self._account, self._prowler = scope, account, prowler

    def compose(self) -> ComposeResult:
        with Vertical(classes="box"):
            yield Say(
                (("New scan", "bold"),), (),
                ("Scope: organizations/123, folders/123 or projects/my-project",),
            )  # fmt: skip
            yield Input(self._scope, id="scope")
            yield Say(("Read as this service account (optional)",))
            yield Input(self._account, id="impersonate")
            yield Checkbox("Run Prowler too (takes longer)", self._prowler, id="prowler")
            yield Say(id="mistake")
            with Horizontal(classes="buttons"):
                yield Button("Start", id="start")
                yield Button("Cancel", id="cancel")

    @on(Input.Submitted)
    def _next(self) -> None:
        self.focus_next()

    @on(Button.Pressed)
    def _pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "cancel":
            self.dismiss(None)
            return
        scope = self.query_one("#scope", Input).value.strip()
        kind, _, name = scope.partition("/")
        if kind not in ("organizations", "folders", "projects") or not name:
            text = "A scope looks like organizations/123, folders/123 or projects/my-project."
            self.query_one("#mistake", Say).say(((text, "fail"),))
            return
        account = self.query_one("#impersonate", Input).value.strip()
        self.dismiss((scope, account, self.query_one("#prowler", Checkbox).value))


class Help(Window):
    def compose(self) -> ComposeResult:
        s = self.app.signs  # type: ignore[attr-defined]
        from gcpguard.palette import SIGN, WORD
        from gcpguard.tui.look import role_of

        keys = (
            ("1-9", "go to a page"), ("Up, Down, Enter", "choose a row"),
            ("Tab", "go to the next part"),
            ("/", "filter results"), ("g", "group results"), ("c", "copy the fix, never run it"),
            ("x", "accept a risk for some time"), ("e", "save a report"), ("s", "start a scan"),
            ("t", "light or dark"), ("m", "menu"), ("Ctrl+P", "commands"), ("q", "quit"),
        )  # fmt: skip
        with VerticalScroll(classes="box"):
            yield Say(
                (("Keys", "bold"),),
                *(((f"{key:17}", "focus"), text) for key, text in keys),
                (), (("Signs", "bold"),),
                *(((f"{s.of(status)}  ", role_of(status)), WORD[status]) for status in SIGN),
                (), (("Filter", "bold"),),
                ("status:fail  sev:high  service:gke  project:shop  source:prowler",),
                ("Every other word must appear in the name, the check or the detail.",),
                (), ("Unknown means that data could not be read. It is never counted as safe.",),
            )  # fmt: skip


class Menu(Window):
    """Everything that can be done, for people who do not know the keys."""

    def __init__(self, entries: list[tuple[str, str, str]]) -> None:
        super().__init__()
        self._entries = entries

    DEFAULT_CSS = "Menu Rows { height: auto; max-height: 24; min-height: 12; }"

    def compose(self) -> ComposeResult:
        with Vertical(classes="box"):
            yield Say((("Menu", "bold"),), ())
            yield Rows(lambda item, _: ((f"{item[0]:>7}  ", "focus"), item[1]))

    def on_mount(self) -> None:
        super().on_mount()
        rows = self.query_one(Rows)
        rows.show_items(self._entries)
        rows.focus()

    @on(Rows.Chosen)
    def _chosen(self, event: Rows.Chosen) -> None:
        event.stop()
        self.dismiss(event.item[2])


class LiveScan(Screen[None]):
    """Progress per data set, and a log of waits, other routes and refusals."""

    DEFAULT_CSS = """
    LiveScan { padding: 1 2; }
    LiveScan #log { height: 1fr; margin-top: 1; }
    """
    BINDINGS: ClassVar[list[BindingType]] = [Binding("escape", "stop", "Stop and keep everything")]
    KINDS = ("wait", "reroute", "failed", "blocked", "partial", "split", "restart", "verified",
             "not verified")  # fmt: skip

    def __init__(self, scope: str) -> None:
        super().__init__()
        self._scope = scope
        self._pages: Counter[str] = Counter()
        self._done: set[str] = set()
        self._reading: dict[str, None] = {}
        self._log: deque[tuple[str, str, str]] = deque(maxlen=2000)
        self._phase = "Reading"
        self._dirty = True
        self.name_of_scan = ""

    def compose(self) -> ComposeResult:
        yield Say(id="head")
        yield Say(id="units")
        yield Rows(self._draw, empty="Waits, other routes and refusals appear here.", id="log")
        yield Say(
            (("Esc stops after the current page. Everything that was read is kept.", "quiet"),)
        )

    def on_mount(self) -> None:
        self.set_interval(0.25, self.paint)

    def _draw(self, item: tuple[str, str, str], width: int) -> Line:
        role = "fail" if item[0] in ("failed", "blocked") else "unknown"
        return ((f"{item[0]:9} ", role), f"{item[1]}  ", (item[2], "quiet"))

    def note(self, unit: str, kind: str, text: str) -> None:
        """Called for every event of the scan, so it only remembers. Drawing happens later."""
        self._dirty = True
        if kind == "scan":
            self.name_of_scan = text
        elif kind == "prowler":
            self._phase = f"Prowler checks {text}"
        elif kind == "judge":
            self._phase = "Judging what was read"
        elif kind in ("page", "done"):
            self._pages[unit] += 1
            self._reading.pop(unit, None)
            if kind == "page":
                self._reading[unit] = None
            else:
                self._done.add(unit)
        elif kind in self.KINDS:
            self._reading.pop(unit, None)
            self._log.append((kind, unit.replace("|", " "), text))

    def paint(self) -> None:
        if not self._dirty:
            return
        self._dirty = False
        pages = sum(self._pages.values())
        self.query_one("#head", Say).say(
            ((f"{self._phase}: {self._scope}", "bold"),),
            ((f"{self.name_of_scan}: {len(self._done):,} data sets, {pages:,} pages", "quiet"),),
        )  # fmt: skip
        lines: list[Line] = [()]
        for unit in list(self._reading)[-4:]:
            lines.append((("  reading ", "focus"), f"{unit.replace('|', ' ')}  ",
                          (f"page {self._pages[unit] + 1}", "quiet")))  # fmt: skip
        self.query_one("#units", Say).say(*lines, *([()] * (5 - len(lines))))
        rows = self.query_one("#log", Rows)
        if len(rows.items) != len(self._log):
            rows.show_items(list(self._log))
            rows.action_edge(1)

    def action_stop(self) -> None:
        self._phase, self._dirty = "Stopping", True
        self.app.stop_scan()  # type: ignore[attr-defined]
