"""The terminal interface."""

import asyncio
import signal
import sys
import traceback
from collections.abc import Iterable
from dataclasses import replace
from datetime import datetime
from pathlib import Path
from typing import Any, ClassVar, NoReturn

import rich
from rich.segment import Segments
from rich.traceback import Traceback
from textual import on, work
from textual.app import App, ComposeResult, SystemCommand
from textual.binding import Binding, BindingType
from textual.containers import Horizontal
from textual.events import Click, Resize
from textual.screen import Screen
from textual.scrollbar import ScrollBar
from textual.widgets import ContentSwitcher, Input
from textual.worker import Worker, WorkerState

from gcpguard import gcloud, leaving
from gcpguard.app import Finished, Options, ScanRun, clock, export, judge, read_settings
from gcpguard.connections import Connection, ConnectionFile
from gcpguard.export.bundle import Saved, default_folder
from gcpguard.library import Library, config_file
from gcpguard.mark import TEXT
from gcpguard.model import Result, Status
from gcpguard.report import Report
from gcpguard.review.exceptions import ExceptionFile
from gcpguard.review.jobs import Job
from gcpguard.review.lines import FileMistake
from gcpguard.safetext import clean
from gcpguard.scan.auth import Way
from gcpguard.scan.engine import Outcome
from gcpguard.store import Snapshot
from gcpguard.tui.job import JobScreen, without
from gcpguard.tui.keys import Hint, KeyBar
from gcpguard.tui.look import THEMES, PlainScrollBar, Say, Signs
from gcpguard.tui.pages import PAGES, AllResults, Count, Detail, Lead, Page
from gcpguard.tui.setup import Setup, in_terminal, sign_in_again
from gcpguard.tui.welcome import Welcome, example_library, forget_example
from gcpguard.tui.windows import (
    AcceptRisk,
    Connections,
    Help,
    Leave,
    LiveScan,
    Menu,
    ReportSaved,
    Stopped,
    Unfinished,
)

WIDE = 110


class Sidebar(Horizontal, can_focus=True):
    """The list of pages. Moving in it already shows the page."""

    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("up,k", "turn(-1)", "Up", show=False),
        Binding("down,j", "turn(1)", "Down", show=False),
        Binding("left,h", "across(-1)", "Left", show=False),
        Binding("right,l", "across(1)", "Right", show=False),
        Binding("enter", "app.pane(1)", "Open", show=False),
    ]

    def action_turn(self, by: int) -> None:
        app: Any = self.app
        if app.narrow:  # the pages stand side by side, and the list is below
            if by > 0:
                app.action_pane(1)
            return
        app.turn_page(by)

    def action_across(self, by: int) -> None:
        app: Any = self.app
        if app.narrow:
            app.turn_page(by)
        elif by > 0:
            app.action_pane(1)


class Tab(Say):
    """The name of a page. A click opens it."""

    DEFAULT_CSS = """
    Tab { height: 1; padding: 0 1; width: 1fr; }
    Tab:hover { background: $line; }
    """

    def __init__(self, page: type[Page]) -> None:
        super().__init__(id=f"tab{page.number}")
        self.page = page

    def show(self, *, chosen: bool, narrow: bool) -> None:
        role = "bold" if chosen else "quiet"
        name = self.page.label if chosen or not narrow else ""
        pointer = self.app.signs.pointer if chosen else " "  # type: ignore[attr-defined]
        self.set_class(chosen, "chosen")
        self.say(((pointer, "focus"), (f"{self.page.number} {name}".rstrip(), role)))

    def on_click(self, event: Click) -> None:
        event.stop()
        self.app.action_page(self.page.number)  # type: ignore[attr-defined]


class GcpguardApp(App[int]):
    TITLE = "gcpguard"
    CSS = """
    Screen { background: $background; color: $foreground; }
    #top { height: 1; padding: 0 1; }
    #brand { width: 1fr; }
    #body { height: 1fr; }
    #tabs:focus Tab.chosen { background: $line; }
    #tabs { width: 21; height: 1fr; layout: vertical; padding-top: 1; }
    .narrow #body { layout: vertical; }
    .narrow #tabs { width: 1fr; height: 1; layout: horizontal; padding: 0 1; }
    .narrow Tab { width: auto; padding: 0 1 0 0; }
    .narrow Page .split { layout: vertical; }
    .narrow Page .split > Rows { width: 1fr; }
    .narrow Page .detail { width: 1fr; height: 40%; margin: 0; border-left: none;
                           border-top: solid $line; }
    .narrow Page .detail:focus { height: 1fr; border-left: none; border-top: solid $primary; }
    .narrow Page.reading .split > Rows { display: none; }
    .short Overview .columns { display: none; }
    .tiny Overview #verdict { margin-bottom: 0; }
    .tiny Overview .counts { margin: 0; }
    .ascii Page .detail { border-left: ascii $line; }
    .ascii.narrow Page .detail { border-left: none; border-top: ascii $line; }
    ContentSwitcher { width: 1fr; height: 1fr; }
    Window.ascii > .box { border: ascii $line; }
    Window.ascii Button, Window.ascii Button:focus { border: ascii $line; }
    """
    ENABLE_COMMAND_PALETTE = True
    BINDINGS: ClassVar[list[BindingType]] = [
        *(Binding(str(p.number), f"page({p.number})", p.label, show=False) for p in PAGES),
        Binding("escape", "step_back", "Back"),
        Binding("shift+down", "read(1)", "Scroll the details", show=False),
        Binding("shift+up", "read(-1)", "Scroll the details", show=False),
        Binding("slash", "filter", "Search", key_display="/"),
        Binding("f", "status", "Status"),
        Binding("g", "group", "Group"),
        Binding("c", "copy", "Copy"),
        Binding("x", "accept", "Accept"),
        Binding("e", "export", "Export"),
        Binding("s", "scan", "Scan"),
        Binding("t", "theme", "Theme"),
        Binding("m", "menu", "Menu"),
        Binding("question_mark", "help", "Help", key_display="?"),
        Binding("q", "quit", "Quit"),
    ]

    def __init__(
        self, options: Options | None = None, *, scan_id: str = "", plain: bool = False,
        library: Library | None = None, engine_options: dict[str, Any] | None = None,
    ) -> None:  # fmt: skip
        super().__init__()
        self.signs = Signs(plain)
        self.options = options or Options()
        self.library = library or Library()
        self.scan_id = scan_id
        self.report: Report | None = None
        self._engine_options = engine_options or {}
        self._trail: list[tuple[int, Any]] = []  # pages and rows that a link came from
        self._ticks: dict[str, bool] = {}  # what a person chose in the jobs
        self._decided: set[str] = set()  # accepted, but the report does not know it yet
        self._answers: dict[str, dict[str, str]] = {}  # what they filled in, for each job
        self._example: Library | None = None  # invented data, for somebody who only looks
        self._real: Library | None = None
        self._run: ScanRun | None = None
        self._scan_worker: Worker[Finished] | None = None
        self._saving = False  # a report is being written
        self._leaving = False
        self._live: LiveScan | None = None
        if plain:
            ScrollBar.renderer = PlainScrollBar
        for theme in THEMES:
            self.register_theme(theme)
        self.theme = THEMES[0].name

    def compose(self) -> ComposeResult:
        with Horizontal(id="top"):
            yield Say(id="brand")
        with Horizontal(id="body"):
            with Sidebar(id="tabs"):
                for page in PAGES:
                    yield Tab(page)
            with ContentSwitcher(initial="page1"):
                for page in PAGES:
                    yield page()
        yield KeyBar()

    def on_mount(self) -> None:
        self.screen.bindings_updated_signal.subscribe(self, lambda _: self._show_keys())
        self._fit()
        self.action_page(1)
        if not self.scan_id and (newest := self.library.latest()):
            self.scan_id = newest.id
        self._brand()
        if self.scan_id:
            self.load_scan()
        elif not config_file("connections.yaml").exists():
            self.call_after_refresh(self.push_screen, Welcome(), self._welcomed)
        self.run_worker(self._end_forgotten_sign_ins, thread=True, exit_on_error=False)

    def _welcomed(self, answer: str | None) -> None:
        if answer == "scan":
            self._set_up(None)
        elif answer == "example":
            self._example, self._real = example_library(), self.library
            self.library = self._example
            newest = self.library.latest()
            assert newest is not None  # noqa: S101 - it is part of the package
            self.scan_id = newest.id
            self.load_scan()
        elif answer == "quit":
            self.exit(0)

    def _end_example(self) -> None:
        if self._example is not None and self._real is not None:
            self.library = self._real
            forget_example(self._example)
            self._example = None

    def on_unmount(self) -> None:
        self._end_example()

    @staticmethod
    def _end_forgotten_sign_ins() -> None:
        """After a crash, a browser sign-in or a folder can be left that nobody uses."""
        leaving.sweep()
        for folder in ConnectionFile().forgotten_sign_ins():
            gcloud.logout(folder)

    def _fatal_error(self) -> None:
        """Like Textual's own, but without the values of variables, which could be secrets."""
        self.bell()
        trace = Traceback(show_locals=False, width=None, suppress=[rich])
        self._exit_renderables.append(Segments(self.console.render(trace, self.console.options)))
        self._close_messages_no_wait()

    # --- the report

    def _brand(self) -> None:
        name = self.report.scope_name if self.report else "no scan yet, press s to start one"
        label = f"  {self.options.label}" if self.options.label else ""
        if self._example is not None:
            label = "  Example with invented data. Press s to scan yours"
        self.screen_stack[0].query_one("#brand", Say).say(
            ((f"{TEXT} ", "unknown"), ("gcpguard", "bold"), f"  {name}", (label, "quiet"))
        )

    def load_scan(self) -> None:
        self._judging(self.scan_id)

    @work(thread=True, exclusive=True, group="judge", exit_on_error=False)
    def _judging(self, name: str) -> Report:
        return judge(self.library, name, read_settings(self.options))

    @on(Worker.StateChanged)
    def _worker(self, event: Worker.StateChanged) -> None:
        worker = event.worker
        if worker.group == "export" and event.state in (WorkerState.ERROR, WorkerState.SUCCESS):
            self._saving = False
        if self._leaving:
            return
        if worker.group == "scan" and worker is not self._scan_worker:
            return  # an older one, which nobody waits for any more
        if event.state is WorkerState.ERROR:
            if worker.group == "scan":  # any other job has nothing to do with the running scan
                self._close_live()
            self.say(f"Problem: {worker.error}", bad=True)
        elif event.state is WorkerState.SUCCESS and isinstance(worker.result, Report):
            self.show(worker.result)
        elif event.state is WorkerState.SUCCESS and isinstance(worker.result, Saved):
            self.push_screen(ReportSaved(worker.result))
        elif event.state is WorkerState.SUCCESS and isinstance(worker.result, Finished):
            self._finished(worker.result)

    def show(self, report: Report) -> None:
        self.report = report
        self._decided -= {result.key for result in report.having(Status.EXCEPTED)}
        self._brand()
        for page in self.screen_stack[0].query(Page):
            page.load(report)
        for screen in list(self.screen_stack):
            if isinstance(screen, JobScreen):
                screen.reload(report, self._decided)
        self.refresh_bindings()

    def say(self, text: str, *, bad: bool = False) -> None:
        self.notify(clean(text), markup=False, severity="error" if bad else "information")

    # --- layout and pages

    @property
    def narrow(self) -> bool:
        return self.size.width < WIDE

    def on_resize(self, _: Resize) -> None:
        self._fit()

    def _fit(self) -> None:
        screen = self.screen_stack[0]
        screen.set_class(self.narrow, "narrow")
        screen.set_class(self.size.height < 34, "short")
        screen.set_class(self.size.height < 28, "tiny")
        screen.set_class(self.signs.plain, "ascii")
        self._tabs()

    def _tabs(self) -> None:
        chosen = self.page.number
        for tab in self.screen_stack[0].query(Tab):
            tab.show(chosen=tab.page.number == chosen, narrow=self.narrow)

    @property
    def page(self) -> Page:
        switcher = self.screen_stack[0].query_one(ContentSwitcher)
        return switcher.query_one(f"#{switcher.current}", Page)

    def action_page(self, number: int) -> None:
        """Chosen by the person, so there is no way back to remember."""
        self._trail.clear()
        self._open_page(number)
        self.page.rows.focus()

    def _open_page(self, number: int) -> None:
        self.page.remove_class("reading")
        self.screen_stack[0].query_one(ContentSwitcher).current = f"page{number}"
        self._tabs()
        self.refresh_bindings()

    def turn_page(self, by: int) -> None:
        """The page before or after, while the focus stays in the list of pages."""
        self._trail.clear()
        self._open_page((self.page.number - 1 + by) % len(PAGES) + 1)

    # --- panes: pages, list, details

    def action_pane(self, by: int) -> None:
        """Left and Right go from the pages to the list and to the details."""
        if len(self.screen_stack) > 1:
            if by > 0:
                self.screen.focus_next()
            else:
                self.screen.focus_previous()
            return
        side, page = self.query_one(Sidebar), self.page
        details = [d for d in page.query(Detail) if not page.has_class("nothing")]
        if side.has_focus:
            if by > 0:
                page.rows.focus()
        elif details and details[0].has_focus:
            if by < 0:
                self._leave_details()
        elif by < 0:
            side.focus()
        elif details and page.rows.current is not None:
            page.set_class(self.narrow, "reading")
            details[0].focus()

    def _leave_details(self) -> None:
        self.page.remove_class("reading")
        # The list may just have come back to the screen. It can take the focus after that.
        self.call_after_refresh(self.page.rows.focus)

    def action_open(self) -> None:
        """Enter goes one step deeper: to the page behind a row, or into its details."""
        item = self.page.rows.current
        lead = self.page.leads_to(item) if item else None
        if isinstance(item, Job):
            answers = self._answers.setdefault(item.key, {})
            job = without(item, self._decided)
            if job.actions:
                self.push_screen(JobScreen(job, self._ticks, answers))
            else:
                self.say("Every item of this job is decided.")
        elif lead is not None:
            self.follow(lead)
        elif self.page.query(Detail) and not self.page.query_one(Detail).has_focus:
            self.action_pane(1)

    def follow(self, lead: Lead) -> None:
        trail = [*self._trail, (self.page.number, self.page.rows.current)]
        self._open_page(lead.page)
        self._trail = trail
        page = self.page
        if lead.only and isinstance(page, AllResults):
            page.show_only(lead.only, lead.about)
        if lead.item is not None:
            page.rows.select(lead.item)
        page.rows.focus()

    def action_step_back(self) -> None:
        """Esc undoes the last step: a search, the details, a link, and then the list."""
        page = self.page
        if isinstance(self.focused, Input):
            page.rows.focus()
        elif page.query(Detail) and page.query_one(Detail).has_focus:
            self._leave_details()
        elif self._trail:
            number, item = self._trail.pop()
            if isinstance(page, AllResults) and page.only is not None:
                page.set_filter("")
            self._open_page(number)
            self.page.rows.select(item)
            self.page.rows.focus()
        elif not self.query_one(Sidebar).has_focus:
            self.query_one(Sidebar).focus()

    def action_read(self, by: int) -> None:
        for detail in self.page.query(Detail):
            detail.scroll_relative(y=by * 3, animate=False)

    # --- the bottom line

    def _show_keys(self) -> None:
        if len(self.screen_stack) == 1 and self.query(KeyBar):
            self.query_one(KeyBar).show(self._hints())

    def _hints(self) -> list[Hint]:
        if isinstance(self.focused, Input):
            return [
                Hint("Enter", "Go to the results", "step_back", 9),
                Hint("Esc", "Done", "step_back", 8),
            ]
        side = self.query_one(Sidebar).has_focus
        hints = [
            Hint("↑↓", "Pages" if side and not self.narrow else "Move", weight=9),
            Hint("←→", "Pages" if side and self.narrow else "Panes", weight=8),
        ]
        item = None if self.report is None else self.page.rows.current
        if item is not None and not side:
            lead = self.page.leads_to(item)
            read = self.page.query(Detail) and not self.page.query_one(Detail).has_focus
            if lead or read:
                hints.append(Hint("Enter", lead.words if lead else "Read", "open", 9))
        if not side:
            hints.append(Hint("Esc", "Back", "step_back", 7))
        for key, words, action, weight in (
            ("/", "Search", "filter", 6), ("f", "Status", "status", 6), ("g", "Group", "group", 3),
            ("c", "Copy fix", "copy", 7), ("x", "Accept", "accept", 4), ("s", "Scan", "scan", 6),
            ("e", "Report", "export", 3), ("m", "Menu", "menu", 1), ("?", "Help", "help", 8),
            ("q", "Quit", "quit", 8),
        ):  # fmt: skip
            if self.check_action(action, ()):
                hints.append(Hint(key, words, action, weight))
        return hints

    @on(Count.Opened)
    def _count(self, event: Count.Opened) -> None:
        self.follow(Lead(4, ""))
        page = self.page
        assert isinstance(page, AllResults)  # noqa: S101 - for the type checker
        words = {Status.EXCEPTED: "accepted", Status.NOT_APPLICABLE: "na"}
        page.set_filter(f"status:{words.get(event.status, event.status.value.lower())}")

    # --- keys

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        """The footer shows a key only where it does something."""
        if action in (
            "page",
            "filter",
            "status",
            "group",
            "copy",
            "accept",
            "export",
            "scan",
            "menu",
            "back",
            "read",
        ) and (len(self.screen_stack) > 1):
            return False
        if action == "filter":
            return self.report is not None
        if action in ("status", "group"):
            return self.report is not None and "group" in self.page.can
        if action == "copy":
            return self.report is not None and "copy" in self.page.can and bool(self.page.fix())
        if action == "accept":
            if self.report is None or self._example is not None or "accept" not in self.page.can:
                return False
            result = self.page.result()
            return result is not None and result.status is Status.FAIL
        if action == "export":
            return self.report is not None and self._example is None
        return True

    def action_filter(self) -> None:
        """Search works from everywhere, and always in all results."""
        if not isinstance(self.page, AllResults):
            here = (self.page.number, self.page.rows.current)
            self._open_page(4)
            self._trail = [here]
        self.page.query_one(Input).focus()

    def action_status(self) -> None:
        if isinstance(self.page, AllResults):
            self.page.next_status()

    def action_group(self) -> None:
        page = self.page
        if isinstance(page, AllResults):
            page.next_group()

    def action_copy(self) -> None:
        self.copy_to_clipboard(self.page.fix())
        self.say("The command was sent to the clipboard. Read it before you run it.")

    def action_theme(self) -> None:
        names = [theme.name for theme in THEMES]
        self.theme = names[1 - names.index(self.theme)]

    def action_help(self) -> None:
        if not isinstance(self.screen, Help):
            self.push_screen(Help())

    def action_menu(self) -> None:
        self.push_screen(Menu(self._entries()), self._from_menu)

    def _entries(self) -> list[tuple[str, str, str]]:
        entries = [(str(p.number), p.label, f"page({p.number})") for p in PAGES]
        for key, text, action in (
            ("/", "Search all results", "filter"), ("f", "Next status", "status"),
            ("g", "Group the results", "group"),
            ("c", "Copy the fix", "copy"), ("x", "Accept this risk", "accept"),
            ("e", "Save a report", "export"), ("s", "Set up or start a scan", "scan"),
            ("t", "Light or dark", "theme"), ("?", "Help", "help"), ("q", "Quit", "quit"),
        ):  # fmt: skip
            if self.check_action(action, ()):
                entries.append((key, text, action))
        return entries

    async def _from_menu(self, action: str | None) -> None:
        if action:
            await self.run_action(action)

    def get_system_commands(self, screen: Screen[Any]) -> Iterable[SystemCommand]:
        for key, text, action in self._entries():
            yield SystemCommand(
                text, f"Key {key}", lambda a=action: self.call_later(self.run_action, a)
            )

    # --- accepting a risk

    def action_accept(self) -> None:
        if (result := self.page.result()) is not None:
            self.accept_risks([result], 1)

    def accept_risks(self, results: list[Result], items: int) -> None:
        if self._example is not None:
            self.say("This is an example with invented names. Nothing is saved.")
            return

        def done(answer: tuple[str, str, Any] | None) -> None:
            if answer is None:
                return
            reason, owner, expires = answer
            file = ExceptionFile(self.options.exceptions or config_file("exceptions.yaml"))
            try:
                file.add_many(
                    results, reason=reason, owner=owner, expires=expires, today=clock().date()
                )
            except (FileMistake, OSError) as error:
                self.say(str(error), bad=True)
                return
            self.say(f"Accepted until {expires}. Saved in {file.path}")
            self._decided.update(result.key for result in results)
            for screen in list(self.screen_stack):
                if isinstance(screen, JobScreen):
                    screen.decided(results)
            self.load_scan()

        self.push_screen(AcceptRisk(results, clock().date(), items), done)

    def now(self) -> datetime:
        return clock()

    def jobs_folder(self) -> Path | None:
        """Where scripts and tickets go. Nowhere, while only the example is shown."""
        return None if self._example is not None else (self.options.out or default_folder())

    # --- saving

    def action_export(self) -> None:
        if self._saving:
            return
        self._saving = True
        self.say("Writing the report")
        self._export()

    @work(thread=True, exclusive=True, group="export", exit_on_error=False)
    def _export(self) -> Saved:
        assert self.report is not None  # noqa: S101 - for the type checker
        return export(self.report, self.options)

    # --- scanning

    def _connections(self) -> list[Connection] | None:
        """The saved ones, or None and a message when the file has a mistake."""
        try:
            return ConnectionFile().read()
        except (FileMistake, OSError) as error:
            self.say(str(error), bad=True)
            return None

    def action_scan(self) -> None:
        known = self._connections()
        if known is None:
            return
        unfinished = self._unfinished(known)
        if not known and unfinished is None:
            self._set_up(None)
            return
        self.push_screen(Connections(known, unfinished), self._from_connections)

    def _unfinished(self, known: list[Connection]) -> Unfinished | None:
        """The newest scan, if it never came to its end."""
        newest = (self._real if self._example and self._real else self.library).latest()
        if newest is None or newest.judged:
            return None
        with Snapshot.open(newest.path, read_only=True) as snapshot:
            name = snapshot.get_meta("connection")
            who = snapshot.get_meta("signed_in")
        used = next((one for one in known if one.name == name), None)
        return Unfinished(newest.id, newest.scope, used, who)

    def _set_up(self, connection: Connection | None, resume: Unfinished | None = None) -> None:
        first = self.options
        if resume is not None:
            # Nobody knows any more how this scan was signed in. Never guess it from another one.
            first = Options(scope=resume.scope, prowler=False)
        elif not first.scope and self.report and self._example is None:
            first = replace(first, scope=self.report.scope)

        def done(answer: tuple[Connection, bool] | None) -> None:
            if answer is None:
                return
            saved, start = answer
            if start:
                name = resume.scan_id if resume else ""
                self.start_scan(replace(saved.options(), resume=name))
            else:
                self.say(f"Saved {saved.name}. Press s to scan.")

        self.push_screen(Setup(connection, first), done)

    def _from_connections(self, answer: tuple[str, Any] | None) -> None:
        if answer is None:
            return
        what, item = answer
        if what == "new":
            self._set_up(None)
        elif isinstance(item, Unfinished):
            if item.connection is None:
                self._set_up(None, item)
                return
            base = item.connection.options()
            self.start_scan(replace(base, scope=item.scope, resume=item.scan_id))
        elif what == "start":
            self.start_scan(item.options())
        elif what == "edit":
            self._set_up(item)
        elif what == "again":
            if problem := in_terminal(self, lambda: sign_in_again(item)):
                self.say(problem, bad=True)
            else:
                self.say(f"{item.name} is signed in again.")
        elif what == "delete":
            try:
                ConnectionFile().delete(item)
            except (FileMistake, OSError) as error:
                self.say(str(error), bad=True)
                return
            self.say(f"Deleted {item.name}")
            if item.folder.exists():
                self.run_worker(
                    lambda: gcloud.logout(item.folder), thread=True, exit_on_error=False
                )

    def _go_on_later(self, finished: Finished) -> None:
        """A scan stopped. Offer to continue it here."""
        expired = finished.outcome is Outcome.SIGN_IN_EXPIRED
        known = {one.name: one for one in self._connections() or []}
        used = known.get(self.options.connection)
        ways = (Way.GCLOUD, Way.BROWSER, Way.OAUTH_APP)

        def done(answer: str | None) -> None:
            if answer in (None, "later"):
                return
            again = answer == "again" and used is not None
            problem = in_terminal(self, lambda: sign_in_again(used)) if again else ""  # type: ignore[arg-type]
            if problem:
                self.say(problem, bad=True)
                self._go_on_later(finished)
                return
            self.start_scan(replace(self.options, resume=finished.scan_id))

        text = "Your sign-in expired." if expired else "The scan was stopped."
        can = expired and used is not None and used.sign_in in ways
        self.push_screen(Stopped(text, can_sign_in=can), done)

    def start_scan(self, options: Options) -> None:
        self._end_example()
        self.options = options
        live = self._live = LiveScan(options.scope or options.resume)

        self._run = ScanRun(
            options, self.library, tell=live.note, engine_options=self._engine_options
        )
        self.push_screen(live)
        self._scan_worker = self._scanning(self._run)

    @work(thread=True, group="scan", exit_on_error=False)
    def _scanning(self, run: ScanRun) -> Finished:
        """In a thread of its own, so that nothing in a scan can freeze the interface."""
        return run.execute()

    def stop_scan(self) -> None:
        if self._run is not None:
            self._run.control.stop()

    def _close_live(self) -> None:
        if self._live is not None and self._live in self.screen_stack:
            while self.screen is not self._live:
                self.pop_screen()
            self.pop_screen()
        self._live, self._run = None, None

    def _finished(self, finished: Finished) -> None:
        if self._leaving:
            return
        self._close_live()
        if not finished.scan_id:
            self.say("Stopped before anything was read.")
            return
        self.scan_id = finished.scan_id
        if finished.report is None:
            self._go_on_later(finished)
        if finished.report is not None:
            self.show(finished.report)
            self.action_page(1)
        if finished.saved is not None:
            self.push_screen(ReportSaved(finished.saved))

    # --- quitting

    def _still_running(self) -> tuple[str, str, str] | None:
        """What a person should know before they quit, or nothing."""
        kept = "Everything that was read is saved. You can go on from there later."
        if self._run is not None:
            if self._live is not None and self._live.at_the_end:
                text = "The scan is saved. Only its report would be missing."
                return "The result is almost ready.", text, "Wait for it"
            if self._saving:
                kept += " But the report that is being written now would be lost."
            return "A scan is running.", kept, "Keep scanning"
        if self._saving:
            text = "If you quit now, this report is not saved. The scan itself is."
            return "The report is still being written.", text, "Wait for it"
        return None

    async def action_quit(self) -> None:
        """Works everywhere and never waits. While something runs it asks once."""
        what = None if isinstance(self.screen, Leave) else self._still_running()
        if what is None:
            self.leave()
        else:
            self.push_screen(Leave(*what), lambda sure: self.leave() if sure else None)

    def action_help_quit(self) -> None:
        """People press Ctrl+C to get out, so it gets them out."""
        self.call_later(self.action_quit)

    def leave(self) -> None:
        self._leaving = True
        self.stop_scan()
        self.exit(0)

    def run_and_leave(self, **how: Any) -> NoReturn:
        """The whole life of the program. It ends at once, whatever is still going on."""
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        if sys.platform != "win32":
            for ending in (signal.SIGTERM, signal.SIGHUP):  # also when the window is closed
                if signal.getsignal(ending) is not signal.SIG_IGN:
                    loop.add_signal_handler(ending, self.leave)
        else:
            signal.signal(
                signal.SIGBREAK, lambda *_: loop.call_soon_threadsafe(self.leave)
            )  # fmt: skip
        code = 1
        try:
            code = self.run(loop=loop, **how) or self.return_code or 0
        except KeyboardInterrupt:
            self.leave()
            code = 130
        except Exception:
            traceback.print_exc()
        run = self._run
        if run is not None:
            run.control.stop()
            if words := self._farewell():
                print(words)
        # Half a report is removed. If it is almost done, it may still get its name.
        leaving.now(code, [run.over] if run is not None else [])

    def _farewell(self) -> str:
        """How to go on, because the window with the answer is gone."""
        live = self._live
        if live is None:
            return ""
        live.catch_up()
        name = live.name_of_scan or self.options.resume
        if not name:
            return "The scan had not begun."
        if live.at_the_end:
            return "The scan is saved. Open it with: gcpguard ui"
        return (
            "The scan was stopped. Everything that was read is saved.\n"
            f"Go on with: gcpguard scan --resume {name}\n"
            "Or start gcpguard ui and press s."
        )
