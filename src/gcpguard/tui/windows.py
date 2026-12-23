"""Windows on top of the pages."""

import json
import os
import shutil
import subprocess
import sys
import time
from collections import Counter, deque
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import date, timedelta
from pathlib import Path
from typing import Any, ClassVar

from textual import on
from textual.app import ComposeResult
from textual.await_complete import AwaitComplete
from textual.binding import Binding, BindingType
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen, Screen
from textual.widgets import Button, Input

from gcpguard.connections import Connection
from gcpguard.export.bundle import Saved
from gcpguard.export.data import title
from gcpguard.model import Result, Status
from gcpguard.plain import Cause, Story, place_name, unit_name
from gcpguard.review.lines import FileMistake
from gcpguard.scan.auth import WORDS, Way
from gcpguard.tui.keys import Hint, KeyBar
from gcpguard.tui.look import Line, Say, role_of
from gcpguard.tui.rows import Rows

_SLIP = 0.4  # seconds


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


class Once:
    """A screen that closes only itself.

    Two quick keys can both reach a screen before it is gone. Textual then closes whatever is on
    top the second time, for example the running scan, or it fails because nothing is left.
    """

    typed = False  # a person wrote something here

    def dismiss(self, result: Any = None) -> AwaitComplete:
        if self.app.screen is not self:  # type: ignore[attr-defined]
            return AwaitComplete()  # nothing to wait for
        done: AwaitComplete = super().dismiss(result)  # type: ignore[misc]
        return done

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.has_focus:
            self.typed = True

    async def action_quit_from_here(self) -> None:
        """In a form, a q beside the text field is a slip. It must not cost what was typed."""
        app: Any = self.app  # type: ignore[attr-defined]
        if self.typed:
            app.notify("Esc closes this. Ctrl+Q quits.", markup=False)
        else:
            await app.action_quit()


class Window(Once, ModalScreen[Any]):
    DEFAULT_CSS = """
    Window { align: center middle; background: $background 70%; }
    Window > .box { width: 84; max-width: 96%; height: auto; max-height: 92%; background: $surface;
                    border: solid $line; padding: 1 2; }
    Window .buttons { height: auto; margin-top: 1; }
    Window Button { margin-right: 2; min-width: 10; height: 3; border: solid $line;
                    background: $background; color: $foreground; }
    Window Button:focus, Window Button:hover { border: solid $primary; background: $line;
                                               text-style: bold !important; }
    Window Input { height: 1; border: none; background: $background; margin-bottom: 1;
                   padding: 0 1; }
    Window Input:focus { background: $line; }
    """
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("escape", "close", "Close"),
        # A window hides the keys of the app, and nobody may be locked in.
        Binding("q", "quit_from_here", "Quit", show=False),
        Binding("ctrl+c", "quit_from_here", "Quit", show=False),
        Binding("up", "app.focus_previous", "Up", show=False),
        Binding("down", "app.focus_next", "Down", show=False),
        Binding("left", "app.focus_previous", "Left", show=False),
        Binding("right", "app.focus_next", "Right", show=False),
    ]

    def on_mount(self) -> None:
        self.set_class(self.app.signs.plain, "ascii")  # type: ignore[attr-defined]

    def action_close(self) -> None:
        self.dismiss(None)


class ReportSaved(Window):
    def __init__(self, saved: Saved) -> None:
        super().__init__()
        self.saved = saved

    def compose(self) -> ComposeResult:
        lines: list[Line] = [(("Done. The report is saved", "bold"),), (),
                             (str(self.saved.folder),)]  # fmt: skip
        lines += [((f"Problem: {problem}", "unknown"),) for problem in self.saved.problems]
        with Vertical(classes="box"):
            yield Say(*lines)
            with Horizontal(classes="buttons"):
                yield Button("Show results", id="close")
                yield Button("Open PDF", id="pdf", disabled="report.pdf" not in self.saved.files)
                yield Button("Open folder", id="folder")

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

    def __init__(self, results: Sequence[Result], today: date, items: int = 1) -> None:
        super().__init__()
        self._results, self._today, self._items = results, today, items

    def compose(self) -> ComposeResult:
        many = self._items > 1
        names = list(dict.fromkeys(result.resource.name for result in self._results))
        heading = f"Accept {self._items:,} items as they are" if many else "Accept this risk"
        shown: list[Line] = [((name, "quiet"),) for name in names[:3]]
        if len(names) > 3:
            shown.append(((f"and {len(names) - 3:,} more", "quiet"),))
        with VerticalScroll(classes="box"):
            yield Say(
                ((heading, "bold"),), (), (title(self._results[0]),), *shown, (),
                ("They stay" if many else "The failure stays",
                 " visible as accepted, and ", "return" if many else "returns",
                 " on the end date.",), (),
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

    def on_mount(self) -> None:
        super().on_mount()
        self.query_one("#reason", Input).focus()  # otherwise the box itself would take the keys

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


@dataclass(frozen=True, slots=True)
class Unfinished:
    """A scan that stopped before its end."""

    scan_id: str
    scope: str
    connection: Connection | None
    signed_in: str = ""


class Connections(Window):
    """Saved connections. Returns what to do, and with which one."""

    DEFAULT_CSS = """
    Connections Rows { height: auto; max-height: 14; min-height: 6; }
    Connections #mistake { min-height: 1; }
    """

    def __init__(self, connections: list[Connection], unfinished: Unfinished | None) -> None:
        super().__init__()
        self._connections, self._unfinished = connections, unfinished
        self._sure = False

    def compose(self) -> ComposeResult:
        with Vertical(classes="box"):
            yield Say((("Scan", "bold"),), ())
            yield Rows(self._draw, click_opens=False, leave_at_ends=True)
            yield Say(id="mistake")
            with Horizontal(classes="buttons"):
                yield Button("Start", id="start")
                yield Button("New", id="new")
                yield Button("Edit", id="edit")
                yield Button("Sign in", id="again")
                yield Button("Delete", id="delete")

    def _draw(self, item: Connection | Unfinished, width: int) -> Line:
        if isinstance(item, Unfinished):
            who = f", {item.signed_in}" if item.signed_in else ""
            return (("continue ", "focus"), item.scan_id, (f"  {item.scope}{who}", "quiet"))
        return (item.name, (f"  {item.scope}, {WORDS[item.sign_in]}", "quiet"))

    def on_mount(self) -> None:
        super().on_mount()
        rows = self.query_one(Rows)
        rows.show_items([*([self._unfinished] if self._unfinished else []), *self._connections])
        rows.focus()

    @on(Rows.Moved)
    def _moved(self, event: Rows.Moved) -> None:
        event.stop()
        self._sure = False
        self.query_one("#mistake", Say).say(())
        saved = isinstance(event.item, Connection)
        for name in ("edit", "delete"):
            self.query_one(f"#{name}", Button).disabled = not saved
        way = event.item.sign_in if isinstance(event.item, Connection) else None
        self.query_one("#again", Button).disabled = way not in (
            Way.GCLOUD, Way.BROWSER, Way.OAUTH_APP,
        )  # fmt: skip

    @on(Rows.Chosen)
    def _chosen(self, event: Rows.Chosen) -> None:
        event.stop()
        self.dismiss(("start", event.item))

    @on(Button.Pressed)
    def _pressed(self, event: Button.Pressed) -> None:
        what, item = str(event.button.id), self.query_one(Rows).current
        if what == "delete" and not self._sure:
            self._sure = True
            text = "Press Delete again. Its browser sign-in ends too. Scans and reports stay."
            self.query_one("#mistake", Say).say(((text, "unknown"),))
            return
        if what == "new" or item is not None:
            self.dismiss((what, item))


class Stopped(Window):
    """A scan ended early. Everything is saved, and it can go on from here."""

    def __init__(self, text: str, *, can_sign_in: bool) -> None:
        super().__init__()
        self._text, self._can_sign_in = text, can_sign_in

    def compose(self) -> ComposeResult:
        with Vertical(classes="box"):
            yield Say(((self._text, "bold"),), (), ("Everything that was read is saved.",))
            with Horizontal(classes="buttons"):
                if self._can_sign_in:
                    yield Button("Sign in and continue", id="again")
                yield Button("Continue", id="continue")
                yield Button("Later", id="later")

    @on(Button.Pressed)
    def _pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id)


class Leave(Window):
    """Something is still running. Pressing q again means yes. Returns true to quit."""

    def __init__(self, what: str, meaning: str, stay: str) -> None:
        super().__init__()
        self._what, self._meaning, self._stay = what, meaning, stay

    def compose(self) -> ComposeResult:
        with Vertical(classes="box"):
            yield Say(((self._what, "bold"),), (), (self._meaning,))
            with Horizontal(classes="buttons"):
                yield Button("Quit", id="quit")
                yield Button(self._stay, id="stay")

    @on(Button.Pressed)
    def _pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "quit")


class Help(Window):
    def compose(self) -> ComposeResult:
        s = self.app.signs  # type: ignore[attr-defined]
        from gcpguard.palette import SIGN, WORD
        from gcpguard.tui.look import role_of

        keys = (
            ("Up, Down", "choose a row"), ("Left, Right", "pages, list, details"),
            ("Enter", "go deeper: to a job, the answers or the details"),
            ("Esc", "go back"), ("1-9", "go to a page"),
            ("Shift+Up, Down", "scroll the details from the list"),
            ("/", "search all results"), ("f", "failed, unknown, passed, all"),
            ("g", "group results"), ("c", "copy the fix, never run it"),
            ("x", "accept a risk for some time"),
            ("Space, a", "in a job: choose one, choose all or none"),
            ("e", "save a report"), ("s", "set up a scan"),
            ("t", "light or dark"), ("m", "menu"), ("Ctrl+P", "commands"),
            ("q", "quit, at any time"),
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
    """How far the scan is, and one line for each thing that a person should know."""

    DEFAULT_CSS = """
    LiveScan { padding: 1 2; }
    LiveScan #units { height: 5; }
    LiveScan #log { height: 1fr; margin-top: 1; }
    LiveScan #meaning { height: 5; margin-top: 1; }
    LiveScan.technical #meaning { display: none; }
    """
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("escape", "stop", "Stop and keep everything"),
        Binding("d", "technical", "Technical log"),
    ]
    KINDS = ("wait", "reroute", "failed", "blocked", "partial", "split", "restart", "verified",
             "not verified")  # fmt: skip

    def __init__(self, scope: str) -> None:
        super().__init__()
        self._scope = scope
        self._pages: Counter[str] = Counter()
        self._done: deque[str] = deque(maxlen=3)  # the last ones, newest first
        self._reading: dict[str, None] = {}
        self._log: deque[tuple[str, str, str]] = deque(maxlen=2000)
        self.story = Story()
        self._phase = "Reading"
        self._total = 0
        self._over = 0
        self._began = time.monotonic()
        self._back = 0.0  # when a window above this screen was closed
        self._inbox: deque[tuple[str, str, str]] = deque()  # filled by the thread of the scan
        self._heard = 0
        self._shown = -1
        self.name_of_scan = ""
        self.at_the_end = False  # everything is read, and there is nothing left to stop

    def compose(self) -> ComposeResult:
        yield Say(id="head")
        yield Say(id="units")
        yield Rows(self._draw, empty="Everything that was asked so far could be read.", id="log")
        yield Say(id="meaning")
        yield KeyBar()

    def on_mount(self) -> None:
        self.set_interval(0.25, self.paint)
        self.query_one(Rows).focus()
        self._keys()

    def on_screen_resume(self) -> None:
        self._back = time.monotonic()

    def _keys(self) -> None:
        other = "Plain words" if self.has_class("technical") else "Technical log"
        self.query_one(KeyBar).show([
            Hint("↑↓", "Move", weight=5), Hint("d", other, "screen.technical", 6),
            Hint("Esc", "Stop. Everything that was read is kept", "screen.stop", 9),
            Hint("q", "Quit", "app.quit", 8),
        ])  # fmt: skip

    def _draw(self, item: Cause | tuple[str, str, str], width: int) -> Line:
        if isinstance(item, tuple):
            role = "fail" if item[0] in ("failed", "blocked") else "unknown"
            return ((f"{item[0]:9} ", role), f"{item[1]}  ", (item[2], "quiet"))
        signs = self.app.signs  # type: ignore[attr-defined]
        bad = item.kind in ("refused", "off", "wall")
        status = Status.UNKNOWN if bad else Status.NOT_APPLICABLE
        listed = len(item.data) > 1 and item.kind not in ("closed", "pause", "note")
        some = f"  {', '.join(item.data)}" if listed else ""
        return (
            (f"{signs.of(status)} ", role_of(status)), (item.title(self.story.names), ""),
            (some, "quiet"),
        )  # fmt: skip

    def note(self, unit: str, kind: str, text: str) -> None:
        """Called for every event, in the thread of the scan. So it only puts it into the box."""
        self._inbox.append((unit, kind, text))

    def _hear(self, unit: str, kind: str, text: str) -> None:
        if kind == "units":
            self._total = int(text)
        elif kind == "finished":
            self._over = int(text)
        elif kind == "scan":
            self.name_of_scan = text
        elif kind == "names":
            self.story.names.update(json.loads(text))
        elif kind == "prowler":
            self._phase = f"Prowler checks {text}"
        elif kind == "judge":
            self._phase = "Judging what was read"
            self.at_the_end = True
        elif kind == "write":
            self._phase = "Writing the report"
        elif kind in ("page", "done"):
            self._pages[unit] += 1
            self._reading.pop(unit, None)
            if kind == "page":
                self._reading[unit] = None
            else:
                self._done.appendleft(unit)
        elif kind in self.KINDS:
            self._reading.pop(unit, None)
            self._log.append((kind, unit.replace("|", " "), text))
            self.story.hear(unit, kind, text)
            self._heard += 1

    def catch_up(self) -> None:
        while self._inbox:
            self._hear(*self._inbox.popleft())

    def paint(self) -> None:
        self.catch_up()
        self.query_one("#head", Say).say(
            ((f"{self._phase}: {self._where()}", "bold"),),
            self._bar(),
            (("gcpguard only reads. New parts are found on the way.", "quiet"),),
        )
        names = self.story.names
        now = [
            ((f"  {unit_name(unit, names)}", ""), (f"  page {self._pages[unit] + 1}", "quiet"))
            for unit in list(self._reading)[-3:]
        ]
        done = [((f"  {unit_name(unit, names)}", ""),) for unit in self._done if "|" in unit]
        words, lines = ("Now reading", now) if now else ("Just read", done)
        self.query_one("#units", Say).say((), *([((words, "bold"),), *lines] if lines else []))
        if self._heard != self._shown:
            self._shown = self._heard
            self._fill()

    def _where(self) -> str:
        """The name of the scope, as soon as somebody could read it."""
        if self._scope.startswith("projects/") and self._scope not in self.story.names:
            return self._scope.removeprefix("projects/")
        return place_name(self._scope, self.story.names) if "/" in self._scope else self._scope

    def _fill(self) -> None:
        rows = self.query_one("#log", Rows)
        if self.has_class("technical"):
            rows.show_items(list(self._log))
            rows.action_edge(1)
            return
        chosen, causes = rows.current, self.story.causes()
        rows.show_items(causes)
        if isinstance(chosen, Cause):
            rows.select(chosen)

    @on(Rows.Moved)
    def _explain(self, event: Rows.Moved) -> None:
        event.stop()
        lines: list[Line] = []
        if isinstance(event.item, Cause):
            cause = event.item
            lines.append(((cause.title(self.story.names), "bold"),))
            if cause.why and cause.kind != "note":
                lines.append((cause.why[0].upper() + cause.why[1:] + ".",))
            if len(cause.data) > 1 and cause.kind in ("refused", "off", "wall", "other way"):
                lines.append((", ".join(cause.data),))
            if cause.meaning:
                lines.append(((cause.meaning, "quiet"),))
        self.query_one("#meaning", Say).say(*lines)

    def action_technical(self) -> None:
        self.toggle_class("technical")
        self._keys()
        self._fill()

    def _bar(self) -> Line:
        """How far the scan is, and for how long it has been running."""
        signs = self.app.signs  # type: ignore[attr-defined]
        minutes, seconds = divmod(int(time.monotonic() - self._began), 60)
        clock = f"  {minutes}:{seconds:02}"
        if not self._total:
            return (("Starting", "quiet"), (clock, "quiet"))
        width = max(10, min(50, self.size.width - 40))
        full = min(width, width * self._over // self._total)
        return (
            (signs.full * full, "focus"), (signs.light * (width - full), "line"),
            (f"  {self._over:,} of {self._total:,} parts", "bold"), (clock, "quiet"),
        )  # fmt: skip

    def action_stop(self) -> None:
        if time.monotonic() - self._back < _SLIP:
            return  # the second of two quick keys, meant for the window that was here
        if self.at_the_end:
            self.app.say("Everything is read. The result is there in a moment.")  # type: ignore[attr-defined]
            return
        self._phase = "Stopping"
        self.app.stop_scan()  # type: ignore[attr-defined]
