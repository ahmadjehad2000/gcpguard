"""One job: choose what to fix, mark the rest as meant to be, and take the result with you."""

from collections.abc import Container, Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any, ClassVar

from textual import on
from textual.app import ComposeResult
from textual.binding import Binding, BindingType
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.events import Resize
from textual.screen import Screen
from textual.widgets import Button, Input

from gcpguard.export.handover import (
    BLANKS,
    SHARED,
    HandoverError,
    asks_to_share,
    blanks,
    code_change,
    example,
    not_in_script,
    problem,
    save,
    script,
    ticket,
)
from gcpguard.model import Result, Status
from gcpguard.report import Report
from gcpguard.review.jobs import Job, by_hand, item_name
from gcpguard.review.plan import Action
from gcpguard.tui.keys import Hint, KeyBar
from gcpguard.tui.look import Line, Say, role_of
from gcpguard.tui.pages import LETTER, SHELL, Detail, explain_action, explain_result, weight
from gcpguard.tui.rows import Heading, Rows
from gcpguard.tui.setup import Tick
from gcpguard.tui.windows import Once, Window, open_outside

WIDE = 100


def without(job: Job, decided: Container[str]) -> Job:
    """The job without what was accepted a moment ago. The next report will say the same."""
    left = tuple(a for a in job.actions if not any(r.key in decided for r in a.closes))
    return replace(job, actions=left)


class JobScreen(Once, Screen[None]):
    DEFAULT_CSS = """
    JobScreen { background: $background; }
    JobScreen #about { height: auto; padding: 0 1 1 1; }
    JobScreen #items { height: 1fr; padding: 0 1; }
    JobScreen .detail { width: 1fr; height: 1fr; padding: 0 1; margin-left: 1;
                        border-left: solid $line; }
    JobScreen .detail:focus { border-left: solid $primary; }
    JobScreen.narrow #items { layout: vertical; }
    JobScreen.narrow .detail { height: 40%; margin: 0; border-left: none;
                               border-top: solid $line; }
    JobScreen.narrow .detail:focus { border-left: none; border-top: solid $primary; }
    JobScreen.ascii .detail, JobScreen.ascii .detail:focus { border-left: ascii $line; }
    JobScreen.ascii.narrow .detail, JobScreen.ascii.narrow .detail:focus {
        border-left: none; border-top: ascii $line; }
    """
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("escape", "leave", "Back"),
        Binding("space", "tick", "Choose"),
        Binding("a", "all", "All or none"),
        Binding("x", "accept", "Meant to be"),
        Binding("c", "take", "Take it with you"),
        Binding("shift+down", "read(1)", "Scroll the details", show=False),
        Binding("shift+up", "read(-1)", "Scroll the details", show=False),
    ]

    def __init__(self, job: Job, ticks: dict[str, bool], answers: dict[str, str]) -> None:
        super().__init__()
        self.job = job
        self._ticks, self._answers = ticks, answers  # they stay while gcpguard is open

    def compose(self) -> ComposeResult:
        yield Say(id="about")
        with Horizontal(id="items"):
            yield Rows(self._draw)
            with Detail(classes="detail"):
                yield Say(classes="text")
        yield KeyBar()

    @property
    def rows(self) -> Rows:
        return self.query_one(Rows)

    def on_mount(self) -> None:
        self._fit()
        self._fill()
        self.rows.focus()

    def on_resize(self, _: Resize) -> None:
        self._fit()

    def _fit(self) -> None:
        self.set_class(self.app.size.width < WIDE, "narrow")
        self.set_class(self.app.signs.plain, "ascii")  # type: ignore[attr-defined]

    # --- what is chosen

    def is_chosen(self, action: Action) -> bool:
        """One "no" to any of its failures counts. A new item of a careful job is never chosen."""
        said = [self._ticks.get(result.key) for result in action.closes]
        if False in said:
            return False
        if None in said:
            return not self.job.choose_first and self._ticks.get(self._whole, True)
        return True

    @property
    def _whole(self) -> str:
        """Where "none of this job" is kept, which also counts for items that come later."""
        return f"job:{self.job.key}"

    @property
    def chosen(self) -> list[Action]:
        return [action for action in self.job.actions if self.is_chosen(action)]

    def reload(self, report: Report, decided: Container[str] = ()) -> None:
        """The same job after a decision. Without open items there is nothing left to do here."""
        job = next((j for j in report.jobs if j.key == self.job.key), None)
        self._show(without(job, decided) if job else None)

    def decided(self, results: Sequence[Result]) -> None:
        """Take accepted items away at once. Judging again can take a while."""
        self._show(without(self.job, {result.key for result in results}))

    def _show(self, job: Job | None) -> None:
        if job is None or not job.actions:
            self.app.say("Every item of this job is decided.")  # type: ignore[attr-defined]
            while self.app.screen is not self:  # a window on top belongs to this job
                self.app.pop_screen()
            self.dismiss(None)
            return
        at, self.job = self.rows.cursor, job
        self._fill()
        self.rows.cursor = min(at, len(job.actions) - 1)

    def _fill(self) -> None:
        items: list[Any] = list(self.job.actions)
        if self.job.accepted:
            items += [Heading("Meant to be like this"), *self.job.accepted]
        self.rows.show_items(items)
        self._tell()

    def _tell(self) -> None:
        job, chosen = self.job, len(self.chosen)
        numbers: list[Any] = [
            (f"{LETTER[job.severity].strip()}  ", weight(job.severity)),
            (f"{chosen:,} of {len(job.actions):,} chosen", "bold"),
        ]
        if job.accepted:
            numbers.append((f"   {len(job.accepted):,} meant to be", "quiet"))
        if job.fixed:
            numbers.append((f"   {job.fixed:,} fixed since the last scan", "pass"))
        lines: list[Line] = [((job.title, "bold"),), tuple(numbers)]
        if job.choose_first:
            text = "This can stop something that works today, so nothing is chosen for you."
            lines.append(((text, "unknown"),))
        self.query_one("#about", Say).say(*lines)
        self.query_one(KeyBar).show(self._hints())

    def _hints(self) -> Sequence[Hint]:
        return (
            Hint("↑↓", "Move", weight=8), Hint("Space", "Choose", "screen.tick", 9),
            Hint("a", "All or none", "screen.all", 6),
            Hint("x", "Meant to be", "screen.accept", 7),
            Hint("c", "Take it with you", "screen.take", 9),
            Hint("Esc", "Back", "screen.leave", 9),
        )  # fmt: skip

    # --- drawing

    def _draw(self, item: Action | Result, width: int) -> Line:
        if isinstance(item, Result):
            sign = self.app.signs.of(Status.EXCEPTED)  # type: ignore[attr-defined]
            until = item.exception.rsplit(" until ", 1)[-1].rstrip(")")
            words = f"  until {until}"
            return ((f"{sign}   ", role_of(Status.EXCEPTED)), item.resource.short, (words, "quiet"))
        ticked = self.is_chosen(item)
        values = dict(item.closes[0].values)
        places = [values.get("project", ""), values.get("location", "")]
        where = ", ".join(place for place in places if place and place != "global")
        if self.job.accepted_elsewhere(item):
            where = f"somebody accepted this access  {where}"
        return (
            ("[x] " if ticked else "[ ] ", "bold" if ticked else "quiet"),
            item_name(item), (f"  {where}" if where else "", "quiet"),
        )  # fmt: skip

    @on(Rows.Moved)
    def _explain(self, event: Rows.Moved) -> None:
        event.stop()
        lines: list[Line] = []
        if isinstance(event.item, Result):
            lines = explain_result(event.item, self.app.signs)  # type: ignore[attr-defined]
        elif event.item is not None:
            action: Action = event.item
            lines = [((item_name(action), "bold"),), ((action.closes[0].resource.name, "quiet"),)]
            details = dict.fromkeys(result.detail for result in action.closes if result.detail)
            lines += [(detail,) for detail in list(details)[:20]]
            if why := self.job.accepted_elsewhere(action):
                lines += [(), (("Somebody accepted this access", "unknown"),), (why,)]
            lines += [(), *explain_action(action, copies=False)]
            if self.job.reason:
                lines += [(), (("Why it matters", "bold"),), (self.job.reason,)]
        self.query_one(".text", Say).say(*lines)
        self.query_one(".detail", Detail).scroll_home(animate=False)

    # --- keys

    @on(Rows.Chosen)
    def _pressed(self, event: Rows.Chosen) -> None:
        event.stop()
        self.action_tick()

    def action_tick(self) -> None:
        item = self.rows.current
        if isinstance(item, Action):
            wanted = not self.is_chosen(item)
            self._ticks.update({result.key: wanted for result in item.closes})
            self.rows.refresh()
            self._tell()

    def action_all(self) -> None:
        wanted = len(self.chosen) < len(self.job.actions)
        self._ticks[self._whole] = wanted
        for action in self.job.actions:
            self._ticks.update({result.key: wanted for result in action.closes})
        self.rows.refresh()
        self._tell()

    def action_leave(self) -> None:
        self.dismiss(None)

    def action_read(self, by: int) -> None:
        self.query_one(".detail", Detail).scroll_relative(y=by * 3, animate=False)

    def action_accept(self) -> None:
        if chosen := self.chosen:
            results = [result for action in chosen for result in action.closes]
            self.app.accept_risks(results, len(chosen))  # type: ignore[attr-defined]
        else:
            self.app.say("Choose what is meant to be like this first.")  # type: ignore[attr-defined]

    def action_take(self) -> None:
        chosen = self.chosen
        if not chosen:
            self.app.say("Choose what to fix first.")  # type: ignore[attr-defined]
            return

        shown = {result.key for action in chosen for result in action.closes}

        def done(kind: str | None) -> None:
            if kind:  # a new report may have come while the window was open
                still = [a for a in self.chosen if all(r.key in shown for r in a.closes)]
                self._take(kind, still)

        self.app.push_screen(Take(self.job, chosen, self._answers), done)

    def _take(self, kind: str, chosen: Sequence[Action]) -> None:
        folder: Path | None = self.app.jobs_folder()  # type: ignore[attr-defined]
        if folder is None:
            self.app.say("This is an example with invented names. Nothing is saved.")  # type: ignore[attr-defined]
            return
        try:
            text = make(kind, self.job, chosen, self._answers)
            now = self.app.now()  # type: ignore[attr-defined]
            path = save(text, folder, self.job, kind, now)
        except (HandoverError, OSError) as error:
            self.app.say(str(error), bad=True)  # type: ignore[attr-defined]
            return
        scripted = kind in ("powershell", "posix")
        rest = not_in_script(self.job, chosen, self._answers) if scripted else 0
        self.app.push_screen(Taken(kind, path, text, rest))


def make(kind: str, job: Job, chosen: Sequence[Action], answers: Mapping[str, str]) -> str:
    if kind == "code":
        return code_change(job, chosen)
    if kind == "ticket":
        return ticket(job, chosen, answers)
    return script(job, chosen, answers, kind)


class Take(Window):
    """Which form, and what only a person can know. Returns the form."""

    WORDS: ClassVar[dict[str, str]] = {
        "powershell": "PowerShell", "posix": "Bash", "code": "Code change", "ticket": "Ticket",
    }  # fmt: skip

    def __init__(self, job: Job, chosen: Sequence[Action], answers: dict[str, str]) -> None:
        super().__init__()
        self._job, self._chosen, self._answers = job, chosen, answers
        self._blanks = blanks(chosen)
        self._no_script = all(by_hand(action.template) for action in chosen)

    def compose(self) -> ComposeResult:
        number = len(self._chosen)
        items = f"{number:,} item{'' if number == 1 else 's'}"
        with VerticalScroll(classes="box"):
            yield Say(((self._job.title, "bold"), (f"  {items}", "quiet")), ())
            if self._job.warning:
                yield Say((("Before you start", "bold"),), (self._job.warning,), ())
            for name in self._blanks:
                hint = example(name) if number > 1 else ""
                yield Say((BLANKS[name], (f". {hint}" if hint else "", "quiet")))
                yield Input(self._answers.get(name, ""), id=f"blank-{name}", max_length=500)
            if asks_to_share(self._chosen):
                ticked = bool(self._answers.get(SHARED))
                yield Tick("One value is right for all of them", ticked, id="shared")
            if self._no_script:
                yield Say((("No single command makes this change.", "quiet"),))
            yield Say(("gcpguard saves a file, and never runs it.",))
            yield Say(id="mistake")
            with Horizontal(classes="buttons"):
                first = [SHELL, "posix" if SHELL == "powershell" else "powershell"]
                for kind in (*first, "code", "ticket"):
                    off = self._no_script and kind in first
                    yield Button(self.WORDS[kind], id=kind, disabled=off)

    def on_mount(self) -> None:
        super().on_mount()
        if self._blanks:
            self.query(Input).first().focus()
        else:
            next(b for b in self.query(Button) if not b.disabled).focus()

    @on(Input.Submitted)
    def _next(self, event: Input.Submitted) -> None:
        event.stop()
        self.focus_next()

    @on(Button.Pressed)
    def _pressed(self, event: Button.Pressed) -> None:
        kind = str(event.button.id)
        for name in self._blanks:
            self._answers[name] = self.query_one(f"#blank-{name}", Input).value.strip()
        for tick in self.query(Tick):
            self._answers[SHARED] = "yes" if tick.value else ""
        if kind in ("powershell", "posix") and (wrong := problem(self._chosen, self._answers)):
            self.query_one("#mistake", Say).say(((wrong, "fail"),))
            return
        self.dismiss(kind)


class Taken(Window):
    """Where the file is, and how a person starts it."""

    def __init__(self, kind: str, path: Path, text: str, by_hand: int = 0) -> None:
        super().__init__()
        self._kind, self._path, self._text, self._by_hand = kind, path, text, by_hand

    def _start(self) -> str:
        path = str(self._path)
        if self._kind == "powershell":
            quoted = path.replace("'", "''")
            return f"powershell -ExecutionPolicy Bypass -File '{quoted}'"
        if self._kind == "posix":
            quoted = path.replace("'", "'\"'\"'")
            return f"bash '{quoted}'"
        return ""

    def compose(self) -> ComposeResult:
        lines: list[Line] = [(("Saved", "bold"),), (), (str(self._path),)]
        if self._by_hand:
            many = self._by_hand
            text = f"{many:,} item{' is' if many == 1 else 's are'} not in it. Do the rest by hand."
            lines += [(), ((f"{text} The file lists them.", "unknown"),)]
        if start := self._start():
            lines += [
                (), ("Read it first. To start it yourself:",), ((start, "focus"),),
                (), ("It asks before each command, and uses the account of your terminal.",),
            ]  # fmt: skip
        with Vertical(classes="box"):
            yield Say(*lines)
            with Horizontal(classes="buttons"):
                yield Button("Done", id="done")
                yield Button("Copy the start" if start else "Copy the text", id="copy")
                yield Button("Open folder", id="folder")

    @on(Button.Pressed)
    def _pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "done":
            self.dismiss(None)
        elif event.button.id == "copy":
            self.app.copy_to_clipboard(self._start() or self._text)
            self.app.say("Sent to the clipboard.")  # type: ignore[attr-defined]
        elif not open_outside(self._path.parent):
            self.app.notify(f"Open it yourself: {self._path.parent}", markup=False)


__all__ = ["JobScreen", "Take", "Taken", "without"]
