"""The PDF report: the answer first, then what to do, then the proof."""

import io
from collections.abc import Iterator, Sequence
from datetime import datetime
from typing import Any

from reportlab.lib.colors import HexColor
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm
from reportlab.pdfgen.canvas import Canvas
from reportlab.platypus import (
    BaseDocTemplate,
    CondPageBreak,
    Flowable,
    Frame,
    KeepTogether,
    PageBreak,
    PageTemplate,
    Spacer,
)

from gcpguard.export.html import NO_PATHS, paths_were_proven
from gcpguard.export.pdf.shapes import (
    Command,
    Counts,
    PathDiagram,
    ResultBar,
    Row,
    SeverityBars,
    draw_logo,
    draw_mark,
)
from gcpguard.export.pdf.text import (
    BODY,
    LONGEST,
    QUIET,
    SANS_BOLD,
    STRONG,
    Style,
    Text,
    draw_line,
    lay_out,
    load_fonts,
    width_of,
)
from gcpguard.export.words import (
    CONFIDENTIAL,
    SCALE,
    SWITCHED_OFF,
    coverage_words,
    first_steps,
    groups,
    how_it_ran,
    not_covered,
)
from gcpguard.model import Result, Status
from gcpguard.palette import LIGHT
from gcpguard.report import Report
from gcpguard.review.jobs import item_name
from gcpguard.safetext import clean, shorten

MARGIN = 22 * mm
WIDTH = A4[0] - 2 * MARGIN
H1 = Style(SANS_BOLD, 25, 31)
H2 = Style(SANS_BOLD, 17, 22)
H3 = Style(SANS_BOLD, 10.5, 14.5)
LEAD = Style(size=13, leading=18)
SMALL = Style(size=7.5, leading=10, color=LIGHT.muted)
MOST_PATHS, MOST_JOBS, MOST_NAMES = 25, 60, 12


class _Pages(Canvas):  # type: ignore[misc]
    """Knows the number of pages only at the end, so the footers are drawn then."""

    def __init__(self, *args: Any, **options: Any) -> None:
        super().__init__(*args, **options)
        self._kept: list[dict[str, Any]] = []

    def showPage(self) -> None:
        self._kept.append(dict(self.__dict__))
        self._startPage()

    def save(self) -> None:
        total = len(self._kept)
        for number, page in enumerate(self._kept, 1):
            self.__dict__.update(page)
            text = f"Page {number} of {total}"
            draw_line(self, A4[0] - MARGIN - width_of(text, SMALL), 11 * mm, text, SMALL)
            super().showPage()
        super().save()


def _frame(report: Report, *, cover: bool) -> Any:
    def draw(canvas: Any, _: Any) -> None:
        load_fonts()
        canvas.saveState()
        top = A4[1] - 14 * mm
        size = 30 if cover else 14
        draw_mark(canvas, MARGIN, top - size, size)
        name = Style(SANS_BOLD, 17 if cover else 9)
        draw_line(canvas, MARGIN + size + 7, top - size * 0.68, "gcpguard", name)
        label = clean(shorten(report.settings.label, 70))
        logo = report.settings.logo
        if logo and cover:
            draw_logo(canvas, logo, A4[0] - MARGIN, top + 4, 34)
        elif label:
            quiet = Style(size=9 if not cover else 11, color=LIGHT.muted)
            line = lay_out(label, quiet, WIDTH * 0.6)[0]
            x = A4[0] - MARGIN - width_of(line, quiet)
            draw_line(canvas, x, top - size * 0.68, line, quiet)
        canvas.setStrokeColor(HexColor(LIGHT.line))
        canvas.setLineWidth(0.4)
        canvas.line(MARGIN, 16 * mm, A4[0] - MARGIN, 16 * mm)
        draw_line(canvas, MARGIN, 11 * mm, CONFIDENTIAL, SMALL)
        canvas.restoreState()

    return draw


def make_pdf(report: Report, now: datetime) -> bytes:
    load_fonts()
    out = io.BytesIO()
    document = BaseDocTemplate(
        out, pagesize=A4, title="gcpguard report", author="gcpguard", subject=CONFIDENTIAL,
        pageCompression=1,
    )  # fmt: skip
    body = Frame(MARGIN, 20 * mm, WIDTH, A4[1] - 46 * mm, 0, 0, 0, 0)
    cover = Frame(MARGIN, 20 * mm, WIDTH, A4[1] - 68 * mm, 0, 0, 0, 0)
    document.addPageTemplates(
        [
            PageTemplate("cover", [cover], onPage=_frame(report, cover=True),
                         autoNextPageTemplate="body"),
            PageTemplate("body", [body], onPage=_frame(report, cover=False)),
        ]
    )  # fmt: skip
    document.build(list(_story(report, now)), canvasmaker=_Pages)
    return out.getvalue()


def _section(title: str, *, new_page: bool = False) -> Iterator[Flowable]:
    if new_page:
        yield PageBreak()
    else:
        yield Spacer(0, 22)
        yield CondPageBreak(60 * mm)
    yield Text(title, H2, after=8, keep=True)


def _story(report: Report, now: datetime) -> Iterator[Flowable]:
    yield from _cover(report, now)
    yield from _first(report)
    yield from _unseen(report)
    yield from _paths(report)
    yield from _plan(report)
    yield from _coverage(report)
    yield from _failures(report)
    yield from _accepted(report)
    yield from _changes(report)
    yield from _section("How the scan ran")
    yield from _table([(k, v) for k, v in how_it_ran(report)], (0.36, 0.64))
    yield from _section("What is not covered")
    for text in not_covered(report):
        yield Text(f"– {text}", BODY, after=5, longest=600)


def _cover(report: Report, now: datetime) -> Iterator[Flowable]:
    label = report.settings.label
    if label and report.settings.logo:
        yield Text(label, QUIET, longest=120, after=4)
    yield Text(report.scope_name, LEAD, longest=160, after=2)
    yield Text(f"Security report, {now:%d %B %Y}", QUIET, after=42)
    yield Text(report.verdict, H1, after=22)
    yield Text(report.proven, LEAD, after=9)
    yield ResultBar(report)
    yield Spacer(0, 20)
    yield Counts(report)
    yield Spacer(0, 26)
    yield Text("Failures by severity", STRONG, after=7)
    yield SeverityBars(report)
    yield Spacer(0, 24)
    yield Text(
        "Unknown means that the data could not be read. It is never counted as safe. "
        "Accepted risks and failures lower the proven-safe number in the same way.",
        QUIET,
    )


def _first(report: Report) -> Iterator[Flowable]:
    yield from _section("What to do first", new_page=True)
    steps = first_steps(report)
    if not steps:
        yield Text("There is no failure to fix.")
    for number, text in enumerate(steps, 1):
        yield Text(f"{number}. {text}", LEAD, after=7, longest=400)


def _unseen(report: Report) -> Iterator[Flowable]:
    yield from _section("What we could not see")
    if report.gaps:
        yield Text("These answers are unknown, and they are not counted as safe.", BODY, after=8)
        rows = [(g.missing, g.how_to_clear, f"{g.checks:,}") for g in report.gaps]
        yield from _table(
            [("Missing", "How to clear it", "Answers"), *rows], (0.5, 0.38, 0.12), head=True
        )
    else:
        yield Text("Everything that the checks needed was read.")
    if report.switched_off:
        yield Spacer(0, 12)
        yield Text(SWITCHED_OFF, BODY, after=6)
        for text in report.switched_off:
            yield Text(f"– {text}", QUIET, after=3)


def _paths(report: Report) -> Iterator[Flowable]:
    yield from _section("Takeover paths", new_page=bool(report.paths))
    if not report.paths:
        yield Text(NO_PATHS[paths_were_proven(report)])
        return
    yield Text(
        "Each path starts with an identity that has some access today and ends with control over "
        "who has access to a project, a folder or the organization.",
        BODY,
        after=12,
    )
    for path in report.paths[:MOST_PATHS]:
        word = "Certain" if path.sure else "Uncertain"
        many = "1 step" if len(path.steps) == 1 else f"{len(path.steps)} steps"
        title = Text(f"{word}, {many}", H3, after=5)
        yield KeepTogether([title, PathDiagram(path), Spacer(0, 20)])
    if (more := len(report.paths) - MOST_PATHS) and more > 0:
        yield Text(f"{more} more paths are in report.html and results.json.", QUIET)


def _plan(report: Report) -> Iterator[Flowable]:
    yield from _section("Action plan", new_page=True)
    if not report.jobs:
        yield Text("There is nothing to fix.")
        return
    yield Text(
        "Ordered by how much each change improves. gcpguard never runs these commands. "
        "Replace every YOUR_ value, and test before production.",
        BODY,
        after=12,
    )
    for number, job in enumerate(report.jobs[:MOST_JOBS], 1):
        about = [SCALE[job.severity.value]]
        if job.choose_first:
            about.append("choose first, because it can stop something that works today")
        if job.accepted:
            about.append(f"{len(job.accepted):,} more are meant to be like this")
        parts: list[Flowable] = [
            Text(f"{number}. {job.summary}", H3, longest=2 * LONGEST, after=1),
            Text(". ".join(about), QUIET),
        ]
        first, many = job.actions[0], len(job.actions)
        if many > 1:
            names = ", ".join(shorten(item_name(a), 60) for a in job.actions[:MOST_NAMES])
            rest = f", and {many - MOST_NAMES:,} more" if many > MOST_NAMES else ""
            parts.append(Text(names + rest, BODY, longest=1200, after=3))
        if first.template:
            if many > 1:
                parts.append(Text("The command for the first one:", QUIET))
            parts.append(Command(first.command("posix")))
        elif first.advice:
            parts.append(Text(first.advice, BODY, longest=600, after=3))
        if job.warning:
            parts.append(Text(f"Before you start: {job.warning}", QUIET, longest=600))
        yield KeepTogether([*parts, Spacer(0, 14)])
    more = len(report.jobs) - MOST_JOBS
    text = f"{more} more jobs, and the commands" if more > 0 else "The commands"
    yield Text(f"{text} for every item are in fixes.txt.", QUIET)


def _coverage(report: Report) -> Iterator[Flowable]:
    yield from _section("Coverage by service")
    yield Text(coverage_words(report), BODY, after=8)
    if report.coverage.rows:
        rows = [
            (r.service, r.state, f"{r.resources:,}", str(r.checks)) for r in report.coverage.rows
        ]
        head = ("Service", "State", "Resources", "Checks")
        yield from _table([head, *rows], (0.4, 0.3, 0.16, 0.14), head=True)


def _failures(report: Report) -> Iterator[Flowable]:
    yield from _section("All failures", new_page=True)
    found = groups(report.having(Status.FAIL))
    if not found:
        yield Text("There are none.")
    for check, title, rows in found:
        yield CondPageBreak(32 * mm)
        yield Text(title, H3, longest=2 * LONGEST, keep=True)
        severity = SCALE[rows[0].severity.value]
        yield Text(f"{check}, {severity}, {len(rows):,} found", QUIET, after=4, keep=True)
        for row in rows:
            yield Row(Status.FAIL, row.resource.name, (row.detail, row.other_answer))
        yield Spacer(0, 16)


def _accepted(report: Report) -> Iterator[Flowable]:
    yield from _section("Accepted risks")
    rows = report.having(Status.EXCEPTED)
    if not rows:
        yield Text("No risk is accepted.")
    for row in rows:
        yield Row(Status.EXCEPTED, row.resource.name, (f"{row.check_id}: {row.exception}",))
    for rule in report.expired:
        text = f"Ended: {rule.check} on {rule.resource}. The failure counts again."
        yield Text(text, BODY, after=3, longest=2 * LONGEST)


def _changes(report: Report) -> Iterator[Flowable]:
    yield from _section("Changes")
    changes = report.changes
    if changes is None:
        yield Text("There is no earlier scan of this scope to compare with.")
        return
    yield Text(f"Compared with the scan of {report.previous}.", BODY, after=8)
    kinds: tuple[tuple[str, Sequence[Result], Status], ...] = (
        ("New failures", changes.new, Status.FAIL),
        ("Fixed", changes.fixed, Status.PASS),
        ("Lost from view, which does not mean fixed", changes.lost, Status.UNKNOWN),
        ("Back in view", changes.back, Status.NOT_APPLICABLE),
    )
    for title, rows, sign in kinds:
        yield Text(f"{title}: {len(rows):,}", H3, after=3, keep=bool(rows))
        for row in rows:
            yield Row(sign, row.resource.name, (f"{row.check_id}: {row.detail}",))
        yield Spacer(0, 10)


class _TableRow(Flowable):  # type: ignore[misc]
    def __init__(
        self, cells: Sequence[str], shares: Sequence[float], style: Style, right: Sequence[bool]
    ) -> None:
        super().__init__()
        self._right = right
        self._cells = [clean(shorten(c, 2 * LONGEST)) for c in cells]
        self._shares, self._style = shares, style

    def wrap(self, width: float, height: float) -> tuple[float, float]:
        self.width = width
        self._laid = [
            lay_out(text, self._style, width * share - 10)
            for text, share in zip(self._cells, self._shares, strict=True)
        ]
        self.height = max(map(len, self._laid)) * self._style.leading + 8
        return width, self.height

    def draw(self) -> None:
        self.canv.setStrokeColor(HexColor(LIGHT.line))
        self.canv.setLineWidth(0.4)
        self.canv.line(0, 0, self.width, 0)
        x = 0.0
        for right, lines, share in zip(self._right, self._laid, self._shares, strict=True):
            room = self.width * share - 10
            y = self.height - 13
            for line in lines:
                shift = room - width_of(line, self._style) if right else 0
                draw_line(self.canv, x + shift, y, line, self._style, room)
                y -= self._style.leading
            x += self.width * share


def _table(
    rows: Sequence[Sequence[str]], shares: Sequence[float], *, head: bool = False
) -> Iterator[Flowable]:
    small = Style(size=8.8, leading=12)
    body = rows[1:] if head else rows
    right = [
        head and all(row[i].replace(",", "").isdigit() for row in body) for i in range(len(shares))
    ]
    for i, row in enumerate(rows):
        made = _TableRow(row, shares, Style(SANS_BOLD, 8.8, 12) if head and not i else small, right)
        made.keepWithNext = head and not i
        yield made
