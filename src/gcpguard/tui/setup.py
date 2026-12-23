"""Set up a scan without leaving the interface: sign in, scope, access, options."""

import shlex
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, ClassVar

from textual import on, work
from textual.app import App, ComposeResult
from textual.binding import Binding, BindingType
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.content import Content
from textual.screen import Screen
from textual.widgets import Button, Checkbox, ContentSwitcher, Input
from textual.worker import Worker, WorkerState

from gcpguard import app as controller
from gcpguard import gcloud
from gcpguard.app import Options
from gcpguard.checks.engine import load_checks, types_to_read
from gcpguard.connections import Connection, ConnectionFile, new_id
from gcpguard.doctor import grant_command
from gcpguard.model import Status
from gcpguard.plain import ROLES, data_name
from gcpguard.review.lines import FileMistake
from gcpguard.safetext import clean
from gcpguard.scan.auth import NEEDS_FILE, WORDS, Way, check_file
from gcpguard.scan.discover import Place, Visible, whoami
from gcpguard.scan.errors import classify
from gcpguard.scan.readiness import (
    INVENTORY,
    REVIEWER,
    VIEWER,
    Kind,
    Readiness,
    readiness,
    roles_for,
)
from gcpguard.scan.session import resolve_scope
from gcpguard.tui.keys import Hint, KeyBar
from gcpguard.tui.look import Line, Say, role_of
from gcpguard.tui.rows import Heading, Rows
from gcpguard.tui.windows import Once

STEPS = ("Sign in", "Scope", "Access", "Start")
# What each way means for the person, shown while it is chosen.
ABOUT = {
    Way.GCLOUD: "Fastest. You are already signed in, so there is nothing to do. gcpguard asks "
    "gcloud for a token that ends after an hour.",
    Way.BROWSER: "Opens Google's sign-in page in your browser. gcpguard gets a sign-in of its "
    "own, and your gcloud stays as it is.",
    Way.DEFAULT: "Uses the sign-in that Google's libraries find on this computer, for example "
    "from gcloud auth application-default login.",
    Way.OAUTH_APP: "For companies that block Google's standard sign-in app. You need the client "
    "file of a desktop app from the Google Cloud console.",
    Way.KEY_FILE: "Works without a person, but also for everybody who copies the file, and it "
    "does not end. gcpguard remembers only where the file is. Better: sign in as yourself and "
    "fill in “Act as” below.",
    Way.WORKLOAD: "For build systems and other clouds. The file holds no secret, only how to "
    "sign in.",
}
KEY_WARNING = (
    "A key file works for everybody who copies it, and it does not end. "
    "gcpguard remembers only where the file is."
)
_KINDS = {"organizations": "organization", "folders": "folder", "projects": "project"}


class Tick(Checkbox):
    """A box that shows its state by a letter, not by color alone."""

    @property
    def _button(self) -> Content:
        return Content("[x]" if self.value else "[ ]")


@dataclass(frozen=True, slots=True)
class Choice:
    """One way to sign in, as a row."""

    way: Way
    account: str = ""


def in_terminal(app: App[Any], task: Callable[[], None]) -> str:
    """Give the terminal to gcloud and take it back. Returns what went wrong, if anything."""
    problem = ""
    with app.suspend():
        try:
            task()
        except (gcloud.GcloudProblem, OSError) as error:
            problem = str(error)  # nothing may leave this block, or the screen stays dark
    return problem


def sign_in_again(connection: Connection) -> None:
    """Renew an expired sign-in the way it was made."""
    if connection.sign_in in (Way.BROWSER, Way.OAUTH_APP):
        client = connection.file if connection.sign_in is Way.OAUTH_APP else None
        gcloud.login(connection.folder, client)
    elif connection.sign_in is Way.GCLOUD:
        gcloud.renew(connection.account)


def a_path(text: str) -> Path | None:
    """A path as people paste it, with quotes or with a ~ in front."""
    plain = text.strip().strip("\"'").strip()
    return Path(plain).expanduser() if plain else None


def letter_to_admin(scope: str, member: str, ready: Readiness) -> str:
    """What to send to somebody who may change access. gcpguard never runs any of it."""
    order = [REVIEWER, VIEWER, "roles/iam.denyReviewer", "roles/firebaserules.viewer"]

    def grants(node: str, roles: Sequence[str]) -> list[str]:
        return [grant_command(node, member, role) for role in order if role in roles]

    def list_of(kinds: Sequence[Kind]) -> list[str]:
        return [f"  - {name}" for name in dict.fromkeys(data_name(k.data_type) for k in kinds)]

    lines = [
        f"I want to check the security settings of {scope} with gcpguard, a tool that only reads.",
        "All roles below only allow reading.",
    ]
    if ready.refused or not ready.refused_above:
        kind = _KINDS[scope.split("/", 1)[0]]
        lines += ["", f"For this {kind}. It lets me read what is missing now:"]
        lines += [*list_of(ready.refused), "", *grants(scope, ready.roles or (REVIEWER,))]
    for level in ready.above:
        if level.refused:
            kind = _KINDS[level.node.split("/", 1)[0]]
            name = level.title or level.node
            lines += ["", f"For the {kind} {name} above it, because its settings count there too:",
                      *list_of(level.refused),
                      "", *grants(level.node, level.roles)]  # fmt: skip
    if ready.switch_on:
        lines += ["", f"This is switched off in {ready.pays}, which pays for my requests:",
                  *(f"gcloud services enable {name} --project={shlex.quote(ready.pays)}"
                    for name in ready.switch_on)]  # fmt: skip
    if not ready.inventory:
        lines += [
            "", "Optional. This makes the scan faster and shows every kind of resource. "
            "The Cloud Asset API must be on in the project that pays for the requests:",
            grant_command(scope, member, "roles/cloudasset.viewer"),
        ]  # fmt: skip
    return "\n".join(lines)


@dataclass(frozen=True, slots=True)
class Readable:
    """One line of the access check."""

    kind: Kind
    state: str  # refused, off or ready


class Setup(Once, Screen[tuple[Connection, bool] | None]):
    """Returns the saved connection, and whether to start scanning now."""

    DEFAULT_CSS = """
    Setup { layout: vertical; padding: 0 1; }
    Setup #steps { height: 1; margin-bottom: 1; }
    Setup ContentSwitcher { width: 1fr; height: 1fr; }
    Setup .step { height: 1fr; }
    Setup .step > Say { margin-bottom: 1; }
    Setup .field { height: 1; margin-bottom: 1; }
    Setup .field > Say { width: 27; }
    Setup .field > Input { width: 1fr; }
    Setup Input { height: 1; border: none; background: $surface; padding: 0 1; }
    Setup Input:focus { background: $line; border: none; }
    Setup Checkbox { border: none; background: $background; padding: 0; height: 1; }
    Setup Checkbox:focus { background: $line; }
    Setup Rows { height: 1fr; min-height: 4; margin-bottom: 1; }
    Setup .hidden { display: none; }
    Setup #mistake { height: auto; min-height: 1; max-height: 3; }
    Setup .buttons { height: 1; margin-bottom: 1; }
    Setup #about { height: 3; margin-bottom: 0; }
    Setup .more { height: auto; }
    Setup Button { height: 1; min-width: 8; margin-right: 2; border: none; padding: 0 1;
                   background: $line; color: $foreground; }
    Setup Button:focus { background: $primary !important; color: $background !important;
                         text-style: bold !important; background-tint: $primary 0%; }
    Setup Button:disabled { color: $quiet; }
    """
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("escape", "back", "Back"),
        Binding("ctrl+n", "next", "Next"),
        Binding("q", "quit_from_here", "Quit", show=False),
        Binding("ctrl+c", "quit_from_here", "Quit", show=False),
        Binding("up", "app.focus_previous", "Up", show=False),
        Binding("down", "app.focus_next", "Down", show=False),
        Binding("left", "app.focus_previous", "Left", show=False),
        Binding("right", "app.focus_next", "Right", show=False),
    ]

    def __init__(
        self, connection: Connection | None = None, options: Options | None = None
    ) -> None:
        super().__init__()
        given = options or Options()
        self.draft = connection or Connection(
            "", given.scope, impersonate=given.impersonate, prowler=given.prowler,
            own_domains=given.own_domains, label=given.label, logo=given.logo, out=given.out,
            rules=given.rules, exceptions=given.exceptions, max_minutes=given.max_minutes,
        )  # fmt: skip
        self._is_new = connection is None
        if not self.draft.id:
            self.draft = replace(self.draft, id=new_id())
        self._step = 0
        self._who = ""
        self._places: list[Place] = []
        self._ready: Readiness | None = None
        self._scope_title = ""
        self._busy = False
        self._refused = False  # the last sign-in did not work, so the next one starts afresh
        self._old_id = "" if self._is_new else self.draft.id
        self._shown: Any = None  # the row that was chosen for the person at the start
        self._told: Path | None = None  # the file whose addresses were shown

    # --- the screen

    def compose(self) -> ComposeResult:
        draft = self.draft
        yield Say(id="steps")
        with ContentSwitcher(initial="step0"):
            with Vertical(id="step0", classes="step"):
                yield Say(
                    (("How do you want to sign in?", "bold"),),
                    (("gcpguard only reads, and it never sees a password.", "quiet"),),
                )
                yield Rows(self._draw_choice, id="ways", click_opens=False, leave_at_ends=True)
                yield Say(id="about")
                with Horizontal(classes="field hidden", id="file-field"):
                    yield Say(("File",))
                    yield Input(str(draft.file or ""), id="file", placeholder="path to the file")
                yield Tick(
                    "I know that a key file can leak",
                    draft.key_accepted,
                    id="key",
                    classes="hidden",
                )
                with Horizontal(classes="field"):
                    yield Say(("Act as (optional)",))
                    yield Input(
                        draft.impersonate,
                        id="impersonate",
                        placeholder="scanner@my-project.iam.gserviceaccount.com",
                    )
            with Vertical(id="step1", classes="step"):
                yield Say(
                    (("What do you want to scan?", "bold"),),
                    (
                        (
                            "This is what your account can see. Type to search, or type a scope "
                            "like projects/my-project.",
                            "quiet",
                        ),
                    ),
                )
                yield Input(draft.scope, id="scope", placeholder="search or type a scope")
                yield Rows(
                    self._draw_place,
                    id="places",
                    leave_at_ends=True,
                    click_opens=False,
                    empty="Looking for your projects ...",
                )
            with Vertical(id="step2", classes="step"):
                yield Say(id="answer")
                yield Rows(self._draw_kind, id="kinds", empty="Nothing is missing.")
                yield Say(id="access-note")
            with VerticalScroll(id="step3", classes="step"):
                yield from self._fields()
        yield Say(id="mistake")
        with Horizontal(classes="buttons"):
            yield Button("Next", compact=True, id="next")
            yield Button("Back", compact=True, id="back")
            yield Button("Copy the text for an admin", compact=True, id="letter", classes="hidden")
            yield Button("Save only", compact=True, id="save", classes="hidden")
            yield Button("Cancel", compact=True, id="cancel")
        yield KeyBar()

    def _fields(self) -> ComposeResult:
        draft = self.draft
        yield Say(id="ready")
        limit = f"{draft.max_minutes:g}" if draft.max_minutes else ""
        for name, words, value, hint in (
            ("name", "Save these settings as", draft.name, ""),
            ("label", "Client name in the report", draft.label, "optional"),
            ("domains", "Your own domains", ", ".join(draft.own_domains),
             "optional, example.com, example.org"),
            ("minutes", "Stop after, in minutes", limit, "optional"),
            ("pays", "Project whose quota is used", draft.pays, "optional"),
            ("out", "Folder for reports", str(draft.out or ""), "~/gcpguard-reports"),
            ("logo", "Logo, a PNG file", str(draft.logo or ""), "optional"),
            ("rules", "Your rules file", str(draft.rules or ""), "optional"),
            ("exceptions", "Your accepted risks", str(draft.exceptions or ""), "optional"),
        ):  # fmt: skip
            hidden = "" if name == "name" else " more-field hidden"
            with Horizontal(classes=f"field{hidden}"):
                yield Say((words,))
                yield Input(value, id=name, placeholder=hint)
            if name == "name":
                yield Tick("Also run Prowler, a second scanner. Adds some minutes per project",
                           draft.prowler and not self._is_new, id="prowler")  # fmt: skip
                yield Tick("Show more options", id="more")

    def on_mount(self) -> None:
        self.set_class(self.app.signs.plain, "ascii")  # type: ignore[attr-defined]
        self._show_ways([])
        self._show_step()
        self._find_accounts()

    def _show_step(self) -> None:
        self.query_one(ContentSwitcher).current = f"step{self._step}"
        parts: list[tuple[str, str] | str] = [("(o> ", "unknown"), ("gcpguard   ", "bold")]
        for number, words in enumerate(STEPS):
            sign = "+" if self.app.signs.plain else "✓"  # type: ignore[attr-defined]
            done = f"{sign} " if number < self._step else ""
            role = "focus" if number == self._step else "quiet"
            parts.append((f"{done}{number + 1} {words}   ", role))
        self.query_one("#steps", Say).say(tuple(parts))
        last = self._step == len(STEPS) - 1
        forward = self.query_one("#next", Button)
        forward.label = "Save and scan" if last else "Next"
        forward.refresh(layout=True)  # or it keeps the width of the old text
        self.query_one("#save").set_class(not last, "hidden")
        self.query_one("#back").set_class(self._step == 0, "hidden")
        self.query_one("#letter").set_class(self._step != 2, "hidden")
        self.query_one(KeyBar).show(
            [Hint("↑↓", "Move", weight=9), Hint("Enter", "Choose", weight=9),
             Hint("Ctrl+N", "Start the scan" if last else "Next step", "screen.next", 8),
             Hint("Esc", "Back" if self._step else "Cancel", "screen.back", 8)]
        )  # fmt: skip
        first = ("#ways", "#scope", "#next", "#next")[self._step]
        self.query_one(first).focus()

    def _say(self, text: str, role: str = "fail") -> None:
        self.query_one("#mistake", Say).say(((text, role),) if text else ())

    def _wait(self, text: str) -> None:
        self._busy = True
        self.query_one("#next", Button).disabled = True
        self._say(text, "quiet")

    def _go_on(self) -> None:
        self._busy = False
        self.query_one("#next", Button).disabled = False

    # --- keys and buttons

    @on(Button.Pressed)
    def _pressed(self, event: Button.Pressed) -> None:
        event.stop()
        match event.button.id:
            case "next":
                self.action_next()
            case "back":
                self.action_back()
            case "letter":
                self._copy_letter()
            case "save":
                self._finish(start=False)
            case _:
                self._give_up()

    def _give_up(self) -> None:
        if self.draft.id != self._old_id and self.draft.folder.exists():
            # Nobody will use this sign-in again, so it must not stay behind.
            self.app.run_worker(
                lambda: gcloud.logout(self.draft.folder), thread=True, exit_on_error=False
            )
        self.dismiss(None)

    @on(Input.Submitted)
    def _entered(self, event: Input.Submitted) -> None:
        event.stop()
        if event.input.id == "scope":
            self.action_next()
        else:
            self.focus_next()

    def action_back(self) -> None:
        if self._busy:
            return
        self._say("")
        if self._step == 0:
            self._give_up()
            return
        self._step -= 1
        self._show_step()

    def action_next(self) -> None:
        if self._busy:
            return
        self._say("")
        (self._sign_in, self._choose_scope, self._to_options, self._start)[self._step]()

    def _value(self, name: str) -> str:
        return self.query_one(f"#{name}", Input).value.strip()

    # --- 1: sign in

    @work(thread=True, exclusive=True, group="accounts", exit_on_error=False)
    def _find_accounts(self) -> list[gcloud.Account]:
        return gcloud.accounts()

    def _show_ways(self, accounts: list[gcloud.Account]) -> None:
        ways = self.query_one("#ways", Rows)
        chosen = ways.current
        moved = chosen is not None and chosen != self._shown
        rows: list[Any] = []
        if accounts:
            rows += [Heading("Signed in to gcloud on this computer")]
            rows += [Choice(Way.GCLOUD, a.email) for a in accounts]
        rows += [Heading("Other ways")]
        rows += [Choice(w) for w in Way if w is not Way.GCLOUD]
        ways.show_items(rows)
        wanted = Choice(self.draft.sign_in, self.draft.account)
        if self._is_new and accounts:
            wanted = Choice(Way.GCLOUD, accounts[0].email)
        if moved:  # the list came late, and the person has already chosen something
            wanted = chosen
        for number, row in enumerate(rows):
            same = isinstance(row, Choice) and row.way is wanted.way
            if same and (row.account == wanted.account or row.way is not Way.GCLOUD):
                ways.cursor = number
        if not moved:
            self._shown = ways.current

    def _draw_choice(self, item: Choice, width: int) -> Line:
        if item.way is Way.GCLOUD:
            return (item.account, (f"  {WORDS[Way.GCLOUD]}, recommended", "quiet"))
        return ({
            Way.DEFAULT: "The default sign-in of this computer",
            Way.BROWSER: "Your Google account, in the browser",
            Way.OAUTH_APP: "The browser, with an OAuth app of your own",
            Way.KEY_FILE: "A service account key file",
            Way.WORKLOAD: "A workload identity file",
        }[item.way],)  # fmt: skip

    @on(Rows.Moved, "#ways")
    def _way_moved(self, event: Rows.Moved) -> None:
        event.stop()
        way = event.item.way if event.item else None
        self.query_one("#file-field").set_class(way not in NEEDS_FILE, "hidden")
        self.query_one("#key").set_class(way is not Way.KEY_FILE, "hidden")
        self.query_one("#about", Say).say((ABOUT[way] if way else "",))
        self._say("")

    @on(Checkbox.Changed, "#more")
    def _more(self, event: Checkbox.Changed) -> None:
        event.stop()
        for field in self.query(".more-field"):
            field.set_class(not event.value, "hidden")

    @on(Rows.Chosen)
    def _row_chosen(self, event: Rows.Chosen) -> None:
        event.stop()
        if event.rows.id in ("ways", "places"):
            self.action_next()

    def _sign_in(self) -> None:
        choice = self.query_one("#ways", Rows).current
        if choice is None:
            return
        way: Way = choice.way
        file = a_path(self._value("file")) if way in NEEDS_FILE else None
        accepted = way is Way.KEY_FILE and self.query_one("#key", Tick).value
        try:
            if way in NEEDS_FILE:
                if file is None:
                    raise ValueError("This way to sign in needs a file.")
                notes = check_file(way, file)
                if way is Way.WORKLOAD and notes and self._told != file:
                    self._told = file
                    self._say(f"{'. '.join(notes)}. Choose Next again to use it.", "unknown")
                    return
            if way is Way.KEY_FILE and not accepted:
                raise ValueError(f"{KEY_WARNING} Tick the box if you want to use it.")
        except ValueError as error:
            self._say(str(error))
            return
        before = self.draft
        self.draft = replace(
            before, sign_in=way, account=choice.account, file=file, key_accepted=accepted,
            impersonate=self._value("impersonate"),
        )  # fmt: skip
        if way in (Way.BROWSER, Way.OAUTH_APP):
            same = (before.sign_in, before.file) == (way, file) and not self._refused
            there = same and (self.draft.folder / gcloud.ADC_FILE).exists()
            if not there and self.draft.id == self._old_id:
                # The saved connection keeps its sign-in until the new one is saved.
                self.draft = replace(self.draft, id=new_id())
            self._refused = False
            problem = "" if there else in_terminal(self.app, lambda: sign_in_again(self.draft))
            if problem:
                self._say(problem)
                return
        self._wait("Signing in ...")
        self._connect()

    @work(thread=True, exclusive=True, group="connect", exit_on_error=False)
    def _connect(self) -> tuple[str, list[Place]]:
        google, signed = controller.connect(self.draft.options())
        who = signed.identity if "@" in signed.identity else whoami(google) or signed.identity
        return who, Visible(google).places()

    # --- 2: scope

    def _show_places(self) -> None:
        text = self._value("scope").lower()
        if "/" in text and text == self.draft.scope.lower():
            text = ""  # the saved scope is a choice and not a search
        found: list[Any] = []
        for kind, words in (("organizations", "Organizations"), ("folders", "Folders"),
                            ("projects", "Projects")):  # fmt: skip
            some = [
                p for p in self._places
                if p.name.startswith(kind) and (text in p.title.lower() or text in p.name)
            ]  # fmt: skip
            if some:
                found += [Heading(f"{words} ({len(some)})"), *some]
        rows = self.query_one("#places", Rows)
        empty = "Nothing matches. A full scope like projects/my-project works too."
        rows.show_items(found, empty=empty)
        for number, row in enumerate(found):
            if isinstance(row, Place) and self.draft.scope in (row.name, f"projects/{row.title}"):
                rows.cursor = number

    def _draw_place(self, item: Place, width: int) -> Line:
        return (item.title, (f"  {item.name}", "quiet"))

    @on(Input.Changed, "#scope")
    def _searching(self) -> None:
        self._show_places()

    def _choose_scope(self) -> None:
        typed, place = self._value("scope"), self.query_one("#places", Rows).current
        kind, _, rest = typed.partition("/")
        in_list = place is not None and self.query_one("#places", Rows).has_focus
        if kind in _KINDS and rest and not in_list:
            scope, title = typed, rest
        elif place is not None:
            scope = f"projects/{place.title}" if place.name.startswith("proj") else place.name
            title = place.title
        else:
            self._say("Choose one, or type a scope like projects/my-project.")
            return
        self.draft = replace(self.draft, scope=scope)
        self._scope_title = title
        self._wait("Asking which data your account may read ...")
        self._check_access()

    @work(thread=True, exclusive=True, group="access", exit_on_error=False)
    def _check_access(self) -> tuple[Readiness, str]:
        draft = self.draft
        google, signed = controller.connect(draft.options())
        if not signed.quota_project:
            # An organization has no quota of its own. One of its own projects has to be named.
            titles = {p.name: p.title for p in self._places}
            below = Visible(google).projects_below(draft.scope)
            if below:
                draft = replace(draft, pays=titles.get(below[0], ""))
                google, _ = controller.connect(draft.options())
        types = types_to_read(load_checks().values())
        pays = draft.pays or signed.quota_project
        return readiness(google, resolve_scope(google, draft.scope), types, pays), draft.pays

    # --- 3: access

    def _show_access(self, ready: Readiness) -> None:
        self._ready = ready
        signs = self.app.signs  # type: ignore[attr-defined]
        where = self._scope_title or self.draft.scope
        lines: list[Line] = [((f"What you can read in {where}", "bold"),)]
        if ready.problem:
            lines += [((ready.problem, "unknown"),)]
        elif ready.kinds:
            total, good = len(ready.kinds), sum(kind.ready for kind in ready.kinds)
            here, above = len(ready.refused), ready.refused_above
            off = sum(kind.off for kind in ready.kinds)
            width = max(10, min(40, self.size.width - 40))
            full = width * good // total
            lines.append(((signs.full * full, "pass"), (signs.light * (width - full), "line"),
                          (f"  {good} of {total} kinds of data", "bold")))  # fmt: skip
            parts = [f"{off} belong to services that are switched off"] if off else []
            if here:
                parts.append(f"{here} {'is' if here == 1 else 'are'} refused")
            if above:
                parts.append(f"{above} above it {'is' if above == 1 else 'are'} refused")
            text = ", ".join(parts) + "." if parts else "Nothing is refused."
            if ready.inventory and not above:
                text = ready.sentence
            lines.append(((text[0].upper() + text[1:], "unknown" if here or above else "quiet"),))
        if len(ready.looked_at) > 1:
            lines.append(((f"Looked at {len(ready.looked_at)} of the projects.", "quiet"),))
        self.query_one("#answer", Say).say(*lines)
        self.query_one("#kinds", Rows).show_items(self._access_rows(ready))

    def _access_rows(self, ready: Readiness) -> list[Heading | Readable]:
        """What needs a decision first, and what is fine at the end."""
        rows: list[Heading | Readable] = []

        def part(words: str, kinds: Sequence[Kind], state: str) -> None:
            if kinds:
                rows.append(Heading(f"{words} ({len(kinds)})"))
                named = sorted(kinds, key=lambda kind: data_name(kind.data_type))
                rows.extend(Readable(kind, state) for kind in named)

        part("Refused here", ready.refused, "refused")
        for level in ready.above:
            kind = _KINDS[level.node.split("/", 1)[0]]
            name = level.title or level.node.split("/", 1)[1]
            words = f"Refused in the {kind} {name}, whose settings count here too"
            part(words, level.refused, "refused")
        part("Can be read", [k for k in ready.kinds if k.ready], "ready")
        part("Switched off here, so there is nothing to read",
             [k for k in ready.kinds if k.off], "off")  # fmt: skip
        return rows

    def _draw_kind(self, item: Readable, width: int) -> Line:
        signs = self.app.signs  # type: ignore[attr-defined]
        status = {"refused": Status.UNKNOWN, "ready": Status.PASS, "off": Status.NOT_APPLICABLE}
        found = status[item.state]
        needs = [ROLES.get(role, role) for role in roles_for([item.kind])]
        note = f"  needs the role {' and '.join(needs)}" if needs else ""
        return (
            (f"{signs.of(found)} ", role_of(found)), data_name(item.kind.data_type),
            (note, "quiet"),
        )  # fmt: skip

    @on(Rows.Moved, "#kinds")
    def _explain_kind(self, event: Rows.Moved) -> None:
        event.stop()
        ready = self._ready
        if ready is None:
            return
        lines: list[Line] = []
        if isinstance(event.item, Readable) and event.item.kind.missing:
            lines.append(((f"Missing: {', '.join(event.item.kind.missing)}", "quiet"),))
        if ready.refused or ready.refused_above or ready.problem:
            lines.append(("You can start now. What is refused will be unknown, never passed.",))
            if ready.refused or ready.refused_above:
                text = "To read it too, copy the text below and send it to an admin."
                lines.append(((text, "quiet"),))
        else:
            lines.append(("You can start now.",))
        if not ready.inventory:
            text = "Roles inside Kubernetes clusters can only be read through Asset Inventory."
            lines.append(((text, "quiet"),))
        self.query_one("#access-note", Say).say(*lines)

    def _copy_letter(self) -> None:
        if self._ready is None:
            return
        robot = ".gserviceaccount.com" in self._who
        member = f"{'serviceAccount' if robot else 'user'}:{self._who}"
        if "@" not in self._who:
            member = "user:YOUR_ACCOUNT"
        text = letter_to_admin(self._ready.scope, member, self._ready)
        self.app.copy_to_clipboard(clean_lines(text))
        self._say("The text was sent to the clipboard. gcpguard changes nothing itself.", "quiet")

    def _to_options(self) -> None:
        self._step = 3
        if not self._value("name"):
            self.query_one("#name", Input).value = self._scope_title
        if self.draft.pays and not self._value("pays"):
            self.query_one("#pays", Input).value = self.draft.pays
        self._show_ready()
        self._show_step()

    def _show_ready(self) -> None:
        """One look at everything before it starts."""
        draft, ready = self.draft, self._ready
        who = f"{draft.impersonate}, through {self._who}" if draft.impersonate else self._who
        projects = [p for p in self._places if p.name.startswith("projects/")]
        whole = not draft.scope.startswith("projects/")
        time = "about 3 minutes for each project" if whole else "about 3 minutes"
        lines: list[Line] = [
            (("Ready to scan", "bold"),), (),
            (("What     ", "quiet"), f"{self._scope_title or draft.scope}",
             (f"  {draft.scope}", "quiet")),
            (("As       ", "quiet"), who),
            (("Time     ", "quiet"), time),
            (("Changes  ", "quiet"), "none. gcpguard only reads."),
        ]  # fmt: skip
        if whole and len(projects) > 1:
            note = "This includes every project that you can see there, also production."
            lines.append((("Note     ", "quiet"), (note, "unknown")))
        if ready is not None and (number := len(ready.refused) + ready.refused_above):
            some = (
                f"{number} kind{'' if number == 1 else 's'} of data that your account may not read"
            )
            lines.append((("Unknown  ", "quiet"), some))
        self.query_one("#ready", Say).say(*lines, ())

    # --- 4: options

    def _start(self) -> None:
        self._finish(start=True)

    def _finish(self, *, start: bool) -> None:
        self._say("")
        try:
            minutes = float(text) if (text := self._value("minutes")) else None
        except ValueError:
            self._say("The time limit is a number of minutes, for example 30.")
            return
        domains = tuple(d.strip().lower() for d in self._value("domains").split(",") if d.strip())
        draft = replace(
            self.draft, name=clean(self._value("name")), label=self._value("label"),
            own_domains=domains, max_minutes=minutes, pays=self._value("pays"),
            out=a_path(self._value("out")), logo=a_path(self._value("logo")),
            rules=a_path(self._value("rules")), exceptions=a_path(self._value("exceptions")),
            prowler=self.query_one("#prowler", Tick).value,
        )  # fmt: skip
        try:
            # The same reading as before a scan, so that a wrong file is found here.
            controller.read_settings(draft.options())
            saved = ConnectionFile().save(draft, instead_of=self._old_id)
        except (FileMistake, ValueError, OSError) as error:
            self._say(str(error))
            return
        self._forget_unused(saved)
        self.dismiss((saved, start))

    def _forget_unused(self, saved: Connection) -> None:
        """End browser sign-ins that this connection does not use any more."""
        in_use = saved.folder if saved.sign_in in (Way.BROWSER, Way.OAUTH_APP) else None
        for name in {self._old_id, saved.id} - {""}:
            folder = replace(saved, id=name).folder
            if folder != in_use and folder.exists():
                self.app.run_worker(
                    lambda f=folder: gcloud.logout(f), thread=True, exit_on_error=False
                )

    # --- answers from the background

    @on(Worker.StateChanged)
    def _worker(self, event: Worker.StateChanged) -> None:
        event.stop()
        group, state = event.worker.group, event.state
        if state in (WorkerState.ERROR, WorkerState.SUCCESS) and group != "accounts":
            self._go_on()
        if state is WorkerState.ERROR:
            self._refused = group == "connect"
            if group == "accounts":  # without gcloud the other ways still work
                self._say(f"{event.worker.error} The other ways still work.", "quiet")
            else:
                self._say(self._words(event.worker.error))
        elif state is WorkerState.SUCCESS:
            result: Any = event.worker.result
            if group == "accounts":
                self._show_ways(result)
                if not result and self._step == 0:
                    self._say("Nobody is signed in to gcloud. Choose a way below.", "quiet")
            elif group == "connect":
                self._who, self._places = result
                if not self.draft.account and "@" in self._who and not self.draft.impersonate:
                    self.draft = replace(self.draft, account=self._who)
                self._step = 1
                self._show_places()
                self._show_step()
                self._say(f"Signed in as {self._who}", "quiet")
            elif group == "access":
                self._step = 2
                ready, pays = result
                self.draft = replace(self.draft, pays=pays)
                self._show_access(ready)
                self._show_step()
                self._say("")

    @staticmethod
    def _words(error: BaseException | None) -> str:
        if isinstance(error, ValueError | gcloud.GcloudProblem | RuntimeError | OSError):
            return str(error)
        assert isinstance(error, Exception)  # noqa: S101 - for the type checker
        return f"Google refused: {classify(error)}"


def clean_lines(text: str) -> str:
    return "\n".join(clean(line) for line in text.split("\n"))


__all__ = ["INVENTORY", "Setup", "in_terminal", "sign_in_again"]
