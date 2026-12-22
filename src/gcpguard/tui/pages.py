"""The nine pages. Each one says what its rows are and how one of them is explained."""

import sys
import textwrap
from collections import Counter
from collections.abc import Sequence
from typing import Any, ClassVar

from textual import on
from textual.app import ComposeResult
from textual.binding import Binding, BindingType
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.events import Click, Resize
from textual.message import Message
from textual.widgets import Input

from gcpguard.checks.engine import load_checks
from gcpguard.export.data import title
from gcpguard.export.words import SCALE, SWITCHED_OFF, coverage_words, how_it_ran
from gcpguard.identity.paths import Path as Takeover
from gcpguard.model import Result, Severity, Source, Status, worst
from gcpguard.palette import SIGN, WORD
from gcpguard.report import Gap, Report
from gcpguard.review.plan import Action
from gcpguard.safetext import clean
from gcpguard.tui.filter import ResultIndex, parse
from gcpguard.tui.look import Line, Say, role_of
from gcpguard.tui.rows import Heading, Rows

SHELL = "powershell" if sys.platform == "win32" else "posix"
_LETTER = {
    Severity.CRITICAL: "CRIT",
    Severity.HIGH: "HIGH",
    Severity.MEDIUM: "MED ",
    Severity.LOW: "LOW ",
}


class Page(Vertical):
    """A title, a list and an explanation of the chosen row."""

    DEFAULT_CSS = """
    Page { padding: 0 1; }
    Page > .title { height: auto; margin: 0 0 1 0; }
    Page .split { height: 1fr; }
    Page .detail { width: 1fr; height: 1fr; padding: 0 1; margin-left: 1;
                   border-left: solid $line; }
    """
    number: ClassVar[int] = 0
    label: ClassVar[str] = ""
    empty: ClassVar[str] = "Nothing here."
    can: ClassVar[frozenset[str]] = frozenset()  # actions that work on this page

    def __init__(self) -> None:
        super().__init__(id=f"page{self.number}")
        self.report: Report | None = None

    def compose(self) -> ComposeResult:
        yield Say(classes="title")
        with Horizontal(classes="split"):
            yield Rows(self.draw, empty=self.empty)
            with VerticalScroll(classes="detail", can_focus=True):
                yield Say(classes="text")

    @property
    def rows(self) -> Rows:
        return self.query_one(Rows)

    @property
    def signs(self) -> Any:
        return self.app.signs  # type: ignore[attr-defined]

    def load(self, report: Report) -> None:
        self.report = report
        self.query_one(".title", Say).say(*self.intro(report))
        self.rows.show_items(self.items(report))

    @on(Rows.Moved)
    def _explain(self, event: Rows.Moved) -> None:
        event.stop()
        item = event.item
        self.query_one(".text", Say).say(*(self.explain(item) if item is not None else ()))
        self.query_one(".detail", VerticalScroll).scroll_home(animate=False)
        self.app.refresh_bindings()  # which keys work depends on the chosen row

    # What a page has to define

    def intro(self, report: Report) -> Sequence[Line]:
        return (((self.label, "bold"),),)

    def items(self, report: Report) -> Sequence[Any]:
        return ()

    def draw(self, item: Any, width: int) -> Line:
        return (str(item),)

    def explain(self, item: Any) -> Sequence[Line]:
        return ()

    # What the keys c and x work with

    def fix(self) -> str:
        return ""

    def result(self) -> Result | None:
        return None


def _project_names(report: Report) -> dict[str, str]:
    return {
        r.resource.project: dict(r.values)["project"]
        for r in report.results
        if r.resource.project and dict(r.values).get("project")
    }


def explain_result(result: Result, signs: Any) -> list[Line]:
    """Everything about one answer, in the order in which a person asks."""
    role = role_of(result.status)
    lines: list[Line] = [
        ((f"{signs.of(result.status)} {WORD[result.status]}", role),
         (f"   {SCALE[result.severity.value]}", "bold"), (f"   {result.check_id}", "quiet")),
        ((title(result), "bold"),),
        (),
        (result.resource.name,),
    ]  # fmt: skip
    if result.detail and result.detail != title(result):
        lines += [(result.detail,)]
    if result.other_answer:
        lines += [((result.other_answer, "unknown"),)]
    if result.status is Status.UNKNOWN:
        lines += [(), (("Missing", "bold"),)]
        lines += [
            (f"{gap.missing}. ", (f"To clear it: {gap.how_to_clear}", "quiet"))
            for gap in result.gaps
        ]
    if result.status is Status.EXCEPTED:
        lines += [(), (("Accepted", "bold"),), (result.exception,)]
    if check := load_checks().get(result.check_id):
        lines += [(), (("Why it matters", "bold"),), (check.reason,)]
        if check.cis:
            lines += [((f"CIS {check.cis}", "quiet"),)]
        if not check.verified:
            lines += [
                ((f"Not verified against Google's schema: {check.unverified_because}", "unknown"),)
            ]
    return lines


def explain_action(action: Action) -> list[Line]:
    lines: list[Line] = []
    if command := action.command(SHELL):
        lines += [(("Fix", "bold"), (" (c copies it, nothing is run)", "quiet")), (command,)]
    elif action.advice:
        lines += [(("Advice", "bold"),), (action.advice,)]
    if action.warning:
        lines += [(), (("May break", "bold"),), (action.warning,)]
    return lines


def _wrapped(prefix: str, prefix_role: str, text: str, role: str, width: int) -> list[Line]:
    """Break text ourselves, so that every line keeps what stands in front of it."""
    parts = textwrap.wrap(
        clean(text), max(8, width - len(prefix)), break_long_words=True, break_on_hyphens=False
    )
    return [((prefix, prefix_role), (part, role)) for part in parts or [""]]


# --- 1


class Count(Say, can_focus=True):
    """One of the five numbers. A click or Enter shows the results behind it."""

    DEFAULT_CSS = """
    Count { width: 1fr; height: 2; }
    Count:hover, Count:focus { background: $line; }
    """
    BINDINGS: ClassVar[list[BindingType]] = [Binding("enter", "open", "Show", key_display="Enter")]

    class Opened(Message):
        def __init__(self, status: Status) -> None:
            super().__init__()
            self.status = status

    def __init__(self, status: Status) -> None:
        super().__init__(id=f"count-{status.value.lower()}")
        self.status = status

    def action_open(self) -> None:
        self.post_message(self.Opened(self.status))

    def on_click(self, event: Click) -> None:
        event.stop()
        self.action_open()


class Overview(Page):
    number, label = 1, "Overview"
    DEFAULT_CSS = """
    Overview .counts { height: 2; margin: 1 0; }
    Overview .columns { height: auto; }
    Overview .columns > Say { margin-right: 2; }
    """

    def compose(self) -> ComposeResult:
        with VerticalScroll():
            yield Say(id="verdict")
            yield Say(id="bar")
            with Horizontal(classes="counts"):
                for status in SIGN:
                    yield Count(status)
            with Horizontal(classes="columns"):
                yield Say(id="severity")
                yield Say(id="trend")
            yield Say(id="first")
            yield Say(id="gaps")

    def load(self, report: Report) -> None:
        self.report = report
        counts = report.score.counts
        verdict_role = "failbold" if counts[Status.FAIL] else "bold"
        self.query_one("#verdict", Say).say(
            ((report.verdict, verdict_role),), ((report.proven, "bold"),),
            ((f"{report.scope_name}, {report.started[:16].replace('T', ' ')}", "quiet"),),
        )  # fmt: skip
        for status in SIGN:
            sign = (f"{self.signs.of(status)} ", role_of(status))
            self.query_one(f"#count-{status.value.lower()}", Count).say(
                (sign, (f"{counts[status]:,}", "bold")), ((WORD[status], "quiet"),)
            )
        most = max(report.by_severity.values()) or 1
        rows: list[Line] = [(("Failures by severity", "bold"),)]
        for severity, number in report.by_severity.items():
            bar = self.signs.fail * (0 if not number else max(1, number * 20 // most))
            rows.append((f"{SCALE[severity.value]:9}", (bar, "fail"), f" {number:,}"))
        self.query_one("#severity", Say).say(*rows)
        lows = [low for _, low, _ in report.trend]
        words = (
            f"{lows[0]}% then, {lows[-1]}% now" if len(lows) > 1 else "the first scan of this scope"
        )
        self.query_one("#trend", Say).say(
            (("Proven safe, last 12 scans", "bold"),), ((self.signs.spark(lows), "focus"),),
            ((words, "quiet"),),
        )  # fmt: skip
        plan: list[Line] = [(), (("What to do first", "bold"),)]
        plan += [(f"{i}. {action.summary}",) for i, action in enumerate(report.plan[:3], 1)]
        self.query_one("#first", Say).say(*(plan if report.plan else [*plan, ("Nothing.",)]))
        unseen: list[Line] = [(), (("What we could not see", "bold"),)]
        unseen += [
            ((f"{self.signs.of(Status.UNKNOWN)} ", "unknown"), gap.missing)
            for gap in report.gaps[:4]
        ]
        if len(report.gaps) > 4:
            unseen += [((f"and {len(report.gaps) - 4} more, on page 5", "quiet"),)]
        unseen += [((warning, "unknown"),) for warning in report.rule_warnings]
        if not report.gaps:
            unseen += [("Everything that the checks needed was read.",)]
        unseen += [((coverage_words(report), "quiet"),)]
        self.query_one("#gaps", Say).say(*unseen)
        self._bar()

    def on_resize(self, _: Resize) -> None:
        self._bar()

    def _bar(self) -> None:
        if self.report is None:
            return
        score, width = self.report.score, max(10, self.size.width - 4)
        parts: list[Any] = []
        if not score.total:
            parts = [(self.signs.hatch * width, "unknown")]
        sign = {
            Status.PASS: self.signs.full, Status.UNKNOWN: self.signs.hatch,
            Status.EXCEPTED: self.signs.light, Status.FAIL: self.signs.fail,
        }  # fmt: skip
        at = 0
        done = 0
        for status, char in sign.items():
            if not score.total or not score.counts[status]:
                continue
            done += score.counts[status]
            end = max(at + 1, width * done // score.total)
            parts.append((char * (end - at), role_of(status)))
            at = end
        self.query_one("#bar", Say).say(tuple(parts))


# --- 2


class Plan(Page):
    number, label, empty = 2, "Action plan", "There is nothing to fix."
    can = frozenset({"copy", "accept"})

    def intro(self, report: Report) -> Sequence[Line]:
        text = "One change per row, most useful first. gcpguard never runs a command."
        return (((self.label, "bold"), (f"  {text}", "quiet")),)

    def items(self, report: Report) -> Sequence[Action]:
        return report.plan

    def draw(self, item: Action, width: int) -> Line:
        return (
            (_LETTER[item.severity], "fail"),
            (f" closes {len(item.closes):<4}", "bold"),
            item.title,
        )

    def explain(self, item: Action) -> Sequence[Line]:
        lines: list[Line] = [((item.title, "bold"),), (), *explain_action(item), (),
                             ((f"Closes {len(item.closes)}", "bold"),)]  # fmt: skip
        sign = self.signs.of(Status.FAIL)
        for result in item.closes[:50]:
            lines.append(((f"{sign} ", "fail"), title(result)))
            lines.append(((f"  {result.resource.name}", "quiet"),))
        if len(item.closes) > 50:
            lines.append(((f"and {len(item.closes) - 50} more", "quiet"),))
        return lines

    def fix(self) -> str:
        return self.rows.current.command(SHELL) if self.rows.current else ""

    def result(self) -> Result | None:
        item = self.rows.current
        return item.closes[0] if item and len(item.closes) == 1 else None


# --- 3


class Paths(Page):
    number, label, empty = 3, "Takeover paths", "No takeover path was found."
    can = frozenset({"copy"})

    def intro(self, report: Report) -> Sequence[Line]:
        sure = sum(path.sure for path in report.paths)
        text = f"{sure} certain, {len(report.paths) - sure} uncertain"
        return (((self.label, "bold"), (f"  {text}", "quiet")),)

    def items(self, report: Report) -> Sequence[Takeover]:
        return report.paths

    def draw(self, item: Takeover, width: int) -> Line:
        status = Status.FAIL if item.sure else Status.UNKNOWN
        count = len(item.steps)
        return (
            (f"{self.signs.of(status)} ", role_of(status)),
            (f"{count} step{'s' if count > 1 else ' '} ", "bold"),
            f"{item.origin} ", ("to ", "quiet"), item.what,
        )  # fmt: skip

    def explain(self, item: Takeover) -> Sequence[Line]:
        s = self.signs
        width = max(24, self.query_one(".text", Say).size.width)
        lines: list[Line] = _wrapped("", "", item.origin, "bold", width)

        def link(text: str, role: str, line_role: str) -> None:
            lines.extend(_wrapped(f"  {s.down} ", line_role, text, role, width))

        for i, step in enumerate(item.steps):
            cut = i == item.cut
            line_role = "fail" if cut else "quiet"
            if cut:
                more = f", it closes {item.cut_closes} paths" if item.cut_closes > 1 else ""
                lines.append(((f"  {s.cut} Cut here{more}", "failbold"),))
            link(step.text, "", line_role)
            link(f"because {step.grant}", "quiet", line_role)
            if step.doubt:
                link(f"uncertain: {step.doubt}", "unknown", line_role)
            lines.append(((f"  {s.arrow}", line_role),))
            last = i == len(item.steps) - 1
            becomes = item.what if last and step.becomes == item.target else step.becomes
            lines += _wrapped("", "", becomes, "bold", width)
        if item.steps[-1].becomes != item.target:
            link(f"has {item.final.role} on {item.final.node}", "quiet", "quiet")
            lines.append(((f"  {s.arrow}", "quiet"),))
            lines += _wrapped("", "", item.what, "failbold", width)
        return lines

    def on_resize(self, _: Resize) -> None:
        if (item := self.rows.current) is not None:
            self.query_one(".text", Say).say(*self.explain(item))

    def _action(self) -> Action | None:
        path = self.rows.current
        if path is None or self.report is None:
            return None
        grant = path.steps[path.cut].grant
        wanted = (grant.node, grant.member, grant.role)
        for action in self.report.plan:
            values = dict(action.closes[0].values)
            if wanted == tuple(values.get(f"grant_{k}") for k in ("node", "member", "role")):
                return action
        return None

    def fix(self) -> str:
        action = self._action()
        return action.command(SHELL) if action else ""


# --- 4


class AllResults(Page):
    number, label, empty = 4, "All results", "Nothing matches this filter."
    can = frozenset({"filter", "group", "copy", "accept"})
    GROUPS = ("nothing", "check", "service", "severity", "project", "status")
    DEFAULT_CSS = """
    AllResults Input { height: 1; border: none; background: $surface; padding: 0 1;
                       margin-bottom: 1; }
    AllResults Input:focus { background: $line; }
    """

    def compose(self) -> ComposeResult:
        yield Say(classes="title")
        yield Input(placeholder="Filter: words status:fail sev:high service:gke project:x",
                    id="filter")  # fmt: skip
        with Horizontal(classes="split"):
            yield Rows(self.draw, empty=self.empty)
            with VerticalScroll(classes="detail", can_focus=True):
                yield Say(classes="text")

    def on_mount(self) -> None:
        self.grouped = 0
        self.index = ResultIndex(())
        self._actions: dict[str, Action] = {}

    def load(self, report: Report) -> None:
        self.report = report
        self._names = _project_names(report)
        self.index = ResultIndex(report.results, self._names)
        self._actions = {r.key: action for action in report.plan for r in action.closes}
        self.apply()

    @on(Input.Changed)
    def _typed(self, event: Input.Changed) -> None:
        event.stop()
        self.apply()

    @on(Input.Submitted)
    def _entered(self, event: Input.Submitted) -> None:
        event.stop()
        self.rows.focus()

    def set_filter(self, text: str) -> None:
        self.query_one(Input).value = text
        self.apply()

    def apply(self) -> None:
        query = parse(self.query_one(Input).value)
        found = [self.index.results[i] for i in self.index.find(query)]
        group = self.GROUPS[self.grouped]
        parts: list[Any] = [
            (self.label, "bold"),
            (f"  {len(found):,} of {len(self.index.results):,}", "quiet"),
        ]
        if self.grouped:
            parts.append((f", grouped by {group}", "quiet"))
        if query.unknown:
            parts.append((f"  {query.unknown[0]}: is not known", "unknown"))
        self.query_one(".title", Say).say(tuple(parts))
        self.rows.show_items(self._in_groups(found, group) if self.grouped else found)

    def next_group(self) -> None:
        self.grouped = (self.grouped + 1) % len(self.GROUPS)
        self.apply()

    def _in_groups(self, found: Sequence[Result], group: str) -> list[Any]:
        from gcpguard.tui.filter import service

        groups: dict[str, list[Result]] = {}
        for result in found:
            key = {
                "check": title(result) if result.source is not Source.PROWLER else result.check_id,
                "service": service(result),
                "severity": SCALE[result.severity.value],
                "project": self._names.get(result.resource.project, result.resource.project)
                or "no project",
                "status": WORD[result.status],
            }[group]
            groups.setdefault(key, []).append(result)
        out: list[Any] = []
        for key, rows in groups.items():
            out += [Heading(f"{key} ({len(rows):,})"), *rows]
        return out

    def draw(self, item: Result, width: int) -> Line:
        name = item.resource.short
        room = max(12, width * 2 // 5) if width > 70 else 24
        return (
            (f"{self.signs.of(item.status)} ", role_of(item.status)),
            (f"{_LETTER[item.severity]} ", "quiet"),
            f"{name[: room - 1]:{room}}",
            (title(item), "" if item.status is Status.FAIL else "quiet"),
        )

    def explain(self, item: Result) -> Sequence[Line]:
        lines = explain_result(item, self.signs)
        if action := self._actions.get(item.key):
            lines += [(), *explain_action(action)]
        return lines

    def fix(self) -> str:
        item = self.rows.current
        action = self._actions.get(item.key) if item else None
        return action.command(SHELL) if action else ""

    def result(self) -> Result | None:
        item: Result | None = self.rows.current
        return item


# --- 5


class Unseen(Page):
    number, label = 5, "Could not see"
    empty = "Everything that the checks needed was read."

    def intro(self, report: Report) -> Sequence[Line]:
        text = "These answers are unknown. They are never counted as safe."
        return (((self.label, "bold"), (f"  {text}", "quiet")),)

    def items(self, report: Report) -> Sequence[Any]:
        rows: list[Any] = list(report.gaps)
        bare = [row for row in report.coverage.rows if row.state == "not covered"]
        if bare:
            rows += [Heading(f"Services without any check ({len(bare)})"), *bare]
        if report.switched_off:
            words = f"Switched off, leftovers not seen ({len(report.switched_off)})"
            rows += [Heading(words), *report.switched_off]
        return rows

    def draw(self, item: Any, width: int) -> Line:
        if isinstance(item, Gap):
            sign = (f"{self.signs.of(Status.UNKNOWN)} ", "unknown")
            return (sign, (f"{item.checks:>4} answers ", "bold"), item.missing)
        if isinstance(item, str):
            return (("switched off ", "quiet"), item)
        return (
            ("not covered ", "unknown"),
            item.service,
            (f"  {item.resources:,} resources", "quiet"),
        )

    def explain(self, item: Any) -> Sequence[Line]:
        if isinstance(item, Gap):
            answers = [
                r for r in (self.report.results if self.report else ())
                if any(gap.missing == item.missing for gap in r.gaps)
            ]  # fmt: skip
            checks = Counter(title(r) for r in answers)
            lines: list[Line] = [(("Missing", "bold"),), (item.missing,), (),
                                 (("To clear it", "bold"),), (item.how_to_clear,), (),
                                 (("Answers that wait for it", "bold"),)]  # fmt: skip
            return [*lines, *((f"{number:>4}  {name}",) for name, number in checks.most_common(60))]
        if isinstance(item, str):
            return ((item,), (), (SWITCHED_OFF,))
        return (((item.service, "bold"),), ("Found, but gcpguard has no check for this service.",),
                *(((kind, "quiet"),) for kind in item.uncovered))  # fmt: skip


# --- 6


class ChangesPage(Page):
    number, label, empty = 6, "Changes", "There is no earlier scan of this scope to compare with."

    def intro(self, report: Report) -> Sequence[Line]:
        since = f"  since {report.previous[:16].replace('T', ' ')}" if report.previous else ""
        return (((self.label, "bold"), (since, "quiet")),)

    def items(self, report: Report) -> Sequence[Any]:
        rows: list[Any] = []
        if (c := report.changes) is not None:
            for words, found in (
                ("New failures", c.new), ("Fixed", c.fixed),
                ("Lost from view, which does not mean fixed", c.lost), ("Back in view", c.back),
            ):  # fmt: skip
                rows += [Heading(f"{words} ({len(found):,})"), *found]
        if report.history and report.history.changes:
            rows += [Heading(f"Access ({len(report.history.changes):,})"), *report.history.changes]
        return rows

    def draw(self, item: Any, width: int) -> Line:
        if isinstance(item, Result):
            sign = (f"{self.signs.of(item.status)} ", role_of(item.status))
            return (sign, f"{item.resource.short}  ", (title(item), "quiet"))
        return (
            (f"{item.at[:10]} {item.action} ", "quiet"),
            f"{item.member} ",
            (item.role, "quiet"),
        )

    def explain(self, item: Any) -> Sequence[Line]:
        if isinstance(item, Result):
            return explain_result(item, self.signs)
        return ((item.at,), (f"{item.action}: {item.member}",), (item.role,), (item.resource,))


# --- 7


class ExceptionsPage(Page):
    number, label = 7, "Exceptions"
    empty = "No risk is accepted. Press x on a failure to accept it for some time."

    def items(self, report: Report) -> Sequence[Any]:
        rows: list[Any] = []
        accepted = report.having(Status.EXCEPTED)
        if accepted:
            rows += [Heading(f"Accepted ({len(accepted)})"), *accepted]
        if report.expired:
            rows += [Heading("Ended, the failure counts again"), *report.expired]
        if report.unused:
            rows += [Heading("Match nothing in this scan"), *report.unused]
        return rows

    def draw(self, item: Any, width: int) -> Line:
        if isinstance(item, Result):
            return (
                (f"{self.signs.of(item.status)} ", "quiet"),
                f"{item.resource.short}  ",
                (item.exception, "quiet"),
            )
        return (f"{item.expires.isoformat()}  {item.check}  ", (item.resource, "quiet"))

    def explain(self, item: Any) -> Sequence[Line]:
        if isinstance(item, Result):
            return explain_result(item, self.signs)
        return (((item.check, "bold"),), (item.resource,), (), (f"Reason: {item.reason}",),
                (f"Owner: {item.owner}",), (f"Ends: {item.expires.isoformat()}",))  # fmt: skip


# --- 8


class Frameworks(Page):
    number, label, empty = 8, "Frameworks", "No answer is linked to a control."

    def intro(self, report: Report) -> Sequence[Line]:
        text = "Controls by number only. A control is as good as its worst answer."
        return (((self.label, "bold"), (f"  {text}", "quiet")),)

    def items(self, report: Report) -> Sequence[Any]:
        found: dict[str, dict[str, list[Result]]] = {}
        for result in report.results:
            for name, control in _controls(result):
                found.setdefault(name, {}).setdefault(control, []).append(result)
        rows: list[Any] = []
        for name in sorted(found):
            controls = sorted(found[name].items(), key=lambda pair: _natural(pair[0]))
            rows += [Heading(f"{name} ({len(controls)} controls with an answer)"), *controls]
        return rows

    def draw(self, item: Any, width: int) -> Line:
        control, results = item
        status = worst(r.status for r in results)
        bad = sum(r.status is Status.FAIL for r in results)
        return ((f"{self.signs.of(status)} ", role_of(status)), f"{control:12}",
                (f"{len(results):,} answers, {bad:,} failed", "quiet"))  # fmt: skip

    def explain(self, item: Any) -> Sequence[Line]:
        control, results = item
        lines: list[Line] = [((control, "bold"),), ()]
        for r in sorted(results, key=lambda r: list(SIGN).index(r.status))[:60]:
            lines.append(((f"{self.signs.of(r.status)} ", role_of(r.status)), title(r)))
            lines.append(((f"  {r.resource.name}", "quiet"),))
        return lines


def _controls(result: Result) -> list[tuple[str, str]]:
    import json

    found = []
    if (check := load_checks().get(result.check_id)) and check.cis:
        found += [("CIS-4.0", number.strip()) for number in check.cis.split(",")]
    if frameworks := dict(result.values).get("frameworks"):
        found += [
            (name, control) for name, ids in json.loads(frameworks).items() for control in ids
        ]
    return found


def _natural(text: str) -> list[tuple[int, str]]:
    import re

    return [(int(p), "") if p.isdigit() else (0, p) for p in re.split(r"(\d+)", text) if p]


# --- 9


class HowItRan(Page):
    number, label = 9, "How it ran"

    def items(self, report: Report) -> Sequence[Any]:
        rows: list[Any] = [Heading("Summary"), *how_it_ran(report), Heading("Coverage"),
                           *report.coverage.rows,
                           Heading(f"Log ({len(report.events):,})")]  # fmt: skip
        return [*rows, *reversed(report.events)]

    def draw(self, item: Any, width: int) -> Line:
        if isinstance(item, tuple) and len(item) == 2:
            return ((f"{item[0]:34}", "quiet"), item[1])
        if isinstance(item, tuple):
            return ((f"{item[0][11:19]} ", "quiet"), (f"{item[2]:9} ", "bold"), item[3])
        role = "unknown" if item.state in ("not covered", "could not be read") else "quiet"
        return (
            f"{item.service:28}",
            (f"{item.state:18}", role),
            (f"{item.checks} checks", "quiet"),
        )

    def explain(self, item: Any) -> Sequence[Line]:
        if isinstance(item, tuple) and len(item) == 2:
            return (((item[0], "bold"),), (item[1],))
        if isinstance(item, tuple):
            return (((item[2], "bold"),), (item[0],), (item[1],), (), (item[3],))
        return (((item.service, "bold"),), (item.state,), (f"{item.resources:,} resources",),
                *(((f"no check for {kind}", "quiet"),) for kind in item.uncovered))  # fmt: skip


PAGES: tuple[type[Page], ...] = (
    Overview, Plan, Paths, AllResults, Unseen, ChangesPage, ExceptionsPage, Frameworks, HowItRan,
)  # fmt: skip
