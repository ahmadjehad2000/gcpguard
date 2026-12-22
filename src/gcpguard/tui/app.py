"""The terminal interface."""

from collections.abc import Iterable
from dataclasses import replace
from typing import Any, ClassVar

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
from textual.widgets import ContentSwitcher, Footer, Input
from textual.worker import Worker, WorkerState

from gcpguard import gcloud
from gcpguard.app import Finished, Options, ScanRun, clock, export, judge, read_settings
from gcpguard.connections import Connection, ConnectionFile
from gcpguard.library import Library, config_file
from gcpguard.mark import TEXT
from gcpguard.model import Status
from gcpguard.report import Report
from gcpguard.review.exceptions import ExceptionFile
from gcpguard.review.lines import FileMistake
from gcpguard.safetext import clean
from gcpguard.scan.auth import Way
from gcpguard.scan.engine import Outcome
from gcpguard.store import Snapshot
from gcpguard.tui.look import THEMES, PlainScrollBar, Say, Signs
from gcpguard.tui.pages import PAGES, AllResults, Count, Page
from gcpguard.tui.rows import Rows
from gcpguard.tui.setup import Setup, in_terminal, sign_in_again
from gcpguard.tui.windows import (
    AcceptRisk,
    Connections,
    Help,
    LiveScan,
    Menu,
    ReportSaved,
    Stopped,
    Unfinished,
)

WIDE = 110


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
    #tabs { width: 21; height: 1fr; layout: vertical; padding-top: 1; }
    .narrow #body { layout: vertical; }
    .narrow #tabs { width: 1fr; height: 1; layout: horizontal; padding: 0 1; }
    .narrow Tab { width: auto; padding: 0 1 0 0; }
    .narrow Page .split { layout: vertical; }
    .narrow Page .detail { height: 45%; margin: 0; border-left: none; border-top: solid $line; }
    .narrow Overview .columns { layout: vertical; }
    .narrow Overview .columns > Say { margin-bottom: 1; }
    .ascii Page .detail { border-left: ascii $line; }
    .ascii.narrow Page .detail { border-left: none; border-top: ascii $line; }
    ContentSwitcher { width: 1fr; height: 1fr; }
    Footer { background: $surface; }
    Footer FooterKey { margin-right: 1; }
    Window.ascii > .box { border: ascii $line; }
    Window.ascii Button, Window.ascii Button:focus { border: ascii $line; }
    """
    ENABLE_COMMAND_PALETTE = True
    BINDINGS: ClassVar[list[BindingType]] = [
        *(Binding(str(p.number), f"page({p.number})", p.label, show=False) for p in PAGES),
        Binding("slash", "filter", "Filter", key_display="/"),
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
        self._run: ScanRun | None = None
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
            with Horizontal(id="tabs"):
                for page in PAGES:
                    yield Tab(page)
            with ContentSwitcher(initial="page1"):
                for page in PAGES:
                    yield page()
        yield Footer(show_command_palette=False, compact=True)

    def on_mount(self) -> None:
        self._fit()
        self.action_page(1)
        if not self.scan_id and (newest := self.library.latest()):
            self.scan_id = newest.id
        self._brand()
        if self.scan_id:
            self.load_scan()
        elif not config_file("connections.yaml").exists():
            self.call_after_refresh(self._set_up, None)
        self.run_worker(self._end_forgotten_sign_ins, thread=True, exit_on_error=False)

    @staticmethod
    def _end_forgotten_sign_ins() -> None:
        """After a crash, a browser sign-in can be left that no connection uses."""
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
        self.query_one("#brand", Say).say(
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
        if event.state is WorkerState.ERROR:
            self._close_live()
            self.say(f"Problem: {worker.error}", bad=True)
        elif event.state is WorkerState.SUCCESS and isinstance(worker.result, Report):
            self.show(worker.result)
        elif event.state is WorkerState.SUCCESS and isinstance(worker.result, Finished):
            self._finished(worker.result)

    def show(self, report: Report) -> None:
        self.report = report
        self._brand()
        for page in self.query(Page):
            page.load(report)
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
        self.screen_stack[0].query_one(ContentSwitcher).current = f"page{number}"
        self._tabs()
        target = self.page.query(Count) if number == 1 else self.page.query(Rows)
        if target:
            target.first().focus()
        self.refresh_bindings()

    @on(Count.Opened)
    def _count(self, event: Count.Opened) -> None:
        self.action_page(4)
        page = self.page
        assert isinstance(page, AllResults)  # noqa: S101 - for the type checker
        words = {Status.EXCEPTED: "accepted", Status.NOT_APPLICABLE: "na"}
        page.set_filter(f"status:{words.get(event.status, event.status.value.lower())}")

    # --- keys

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        """The footer shows a key only where it does something."""
        if action in ("page", "filter", "group", "copy", "accept", "export", "scan", "menu") and (
            len(self.screen_stack) > 1
        ):
            return False
        if action in ("filter", "group"):
            return self.report is not None and action in self.page.can
        if action == "copy":
            return self.report is not None and "copy" in self.page.can and bool(self.page.fix())
        if action == "accept":
            if self.report is None or "accept" not in self.page.can:
                return False
            result = self.page.result()
            return result is not None and result.status is Status.FAIL
        if action == "export":
            return self.report is not None
        return True

    def action_filter(self) -> None:
        self.page.query_one(Input).focus()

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
            ("/", "Filter the results", "filter"), ("g", "Group the results", "group"),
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
        result = self.page.result()
        if result is None:
            return

        def done(answer: tuple[str, str, Any] | None) -> None:
            if answer is None:
                return
            reason, owner, expires = answer
            file = ExceptionFile(self.options.exceptions or config_file("exceptions.yaml"))
            try:
                file.add(result, reason=reason, owner=owner, expires=expires, today=clock().date())
            except (FileMistake, OSError) as error:
                self.say(str(error), bad=True)
                return
            self.say(f"Accepted until {expires}. Saved in {file.path}")
            self.load_scan()

        self.push_screen(AcceptRisk(result, clock().date()), done)

    # --- saving

    def action_export(self) -> None:
        self.say("Writing the report")
        self._export()

    @work(thread=True, exclusive=True, group="export", exit_on_error=False)
    def _export(self) -> None:
        assert self.report is not None  # noqa: S101 - for the type checker
        saved = export(self.report, self.options)
        self.call_from_thread(self.push_screen, ReportSaved(saved))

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
        newest = self.library.latest()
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
        elif not first.scope and self.report:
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
                self.run_worker(lambda: gcloud.logout(item.folder), thread=True)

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
        self.options = options
        live = self._live = LiveScan(options.scope or options.resume)

        def tell(unit: str, kind: str, text: str) -> None:
            live.note(unit, kind, text)

        self._run = ScanRun(options, self.library, tell=tell, engine_options=self._engine_options)
        self.push_screen(live)
        self._scanning(self._run)

    @work(exclusive=True, group="scan", exit_on_error=False)
    async def _scanning(self, run: ScanRun) -> Finished:
        return await run.run()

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
        self._close_live()
        self.scan_id = finished.scan_id
        if finished.report is None:
            self._go_on_later(finished)
        if finished.report is not None:
            self.show(finished.report)
            self.action_page(1)
        if finished.saved is not None:
            self.push_screen(ReportSaved(finished.saved))

    async def action_quit(self) -> None:
        if self._run is not None:
            self.stop_scan()
            self.say("Stopping the scan first. Press q again when it has ended.")
            return
        self.exit(0)
