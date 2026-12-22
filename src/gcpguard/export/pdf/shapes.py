"""Drawn parts: the mark, status signs, the result bar, command boxes and path diagrams."""

from collections.abc import Sequence
from pathlib import Path
from typing import Any

from reportlab.lib.colors import HexColor
from reportlab.lib.utils import ImageReader
from reportlab.platypus import Flowable

from gcpguard import mark
from gcpguard.export.pdf.text import (
    CODE,
    LONGEST,
    NAME,
    QUIET,
    SANS_BOLD,
    STRONG,
    Style,
    draw_line,
    lay_out,
    load_fonts,
    width_of,
)
from gcpguard.identity.paths import Path as Takeover
from gcpguard.model import Status
from gcpguard.palette import LIGHT, SIGN, WORD, color_of
from gcpguard.report import Report
from gcpguard.safetext import clean, shorten


def hatched(
    canvas: Any, x: float, y: float, w: float, h: float, color: str, gap: float = 3
) -> None:
    """Unknown is always hatched, so that it can be told apart without color."""
    canvas.saveState()
    area = canvas.beginPath()
    area.rect(x, y, w, h)
    canvas.clipPath(area, stroke=0, fill=0)
    canvas.setStrokeColor(HexColor(color))
    canvas.setLineWidth(gap * 0.4)
    step = x - h
    while step < x + w:
        canvas.line(step, y, step + h, y + h)
        step += gap
    canvas.restoreState()
    canvas.setStrokeColor(HexColor(color))
    canvas.setLineWidth(0.6)
    canvas.rect(x, y, w, h, stroke=1, fill=0)


def draw_mark(canvas: Any, x: float, y: float, size: float) -> None:
    """The goose. Its lower left corner is at x and y."""
    scale = size / mark.SIZE

    def shape(outline: str, color: str) -> None:
        path, words = canvas.beginPath(), iter(outline.split())
        for word in words:
            if word == "Z":
                path.close()
                continue
            kind, numbers = word[0], [float(word[1:]), float(next(words))]
            while kind == "C" and len(numbers) < 6:
                numbers.append(float(next(words)))
            # The drawing counts from the top, a PDF from the bottom.
            at = [
                x + n * scale if k % 2 == 0 else y + size - n * scale for k, n in enumerate(numbers)
            ]
            {"M": path.moveTo, "L": path.lineTo, "C": path.curveTo}[kind](*at)
        canvas.setFillColor(HexColor(color))
        canvas.drawPath(path, stroke=0, fill=1)

    shape(f"{mark.BEAK} {mark.WING}", LIGHT.unknown)
    shape(mark.BODY, LIGHT.text)
    eye_x, eye_y, radius = mark.EYE
    canvas.setFillColor(HexColor("#ffffff"))
    canvas.circle(x + eye_x * scale, y + size - eye_y * scale, radius * scale, stroke=0, fill=1)


def draw_sign(canvas: Any, x: float, y: float, size: float, status: Status) -> None:
    color = color_of(status, LIGHT)
    canvas.saveState()
    canvas.setStrokeColor(HexColor(color))
    canvas.setFillColor(HexColor(color))
    canvas.setLineCap(1)
    canvas.setLineWidth(size * 0.17)
    s = size
    if status is Status.FAIL:
        canvas.line(x + s * 0.18, y + s * 0.18, x + s * 0.82, y + s * 0.82)
        canvas.line(x + s * 0.18, y + s * 0.82, x + s * 0.82, y + s * 0.18)
    elif status is Status.UNKNOWN:
        hatched(canvas, x + s * 0.08, y + s * 0.08, s * 0.84, s * 0.84, color, gap=s / 4)
    elif status is Status.PASS:
        canvas.line(x + s * 0.12, y + s * 0.48, x + s * 0.4, y + s * 0.18)
        canvas.line(x + s * 0.4, y + s * 0.18, x + s * 0.88, y + s * 0.82)
    elif status is Status.EXCEPTED:
        canvas.setLineWidth(size * 0.11)
        canvas.setDash(size * 0.16, size * 0.18)
        canvas.circle(x + s / 2, y + s / 2, s * 0.38, stroke=1, fill=0)
    else:
        canvas.circle(x + s / 2, y + s / 2, s * 0.12, stroke=0, fill=1)
    canvas.restoreState()


class ResultBar(Flowable):  # type: ignore[misc]
    """How much is proven safe, unknown, accepted and failed, as one line."""

    def __init__(self, report: Report, height: float = 16) -> None:
        super().__init__()
        self._counts, self._total = report.score.counts, report.score.total
        self._thick = height

    def wrap(self, width: float, height: float) -> tuple[float, float]:
        self.width = width
        return width, self._thick

    def draw(self) -> None:
        c, x = self.canv, 0.0
        if not self._total:
            hatched(c, 0, 0, self.width, self._thick, LIGHT.unknown, 5)
            return
        for status in (Status.PASS, Status.UNKNOWN, Status.EXCEPTED, Status.FAIL):
            wide = self.width * self._counts[status] / self._total
            if wide <= 0:
                continue
            color = color_of(status, LIGHT)
            if status is Status.UNKNOWN:
                hatched(c, x, 0, wide, self._thick, color, 5)
            else:
                c.setFillColor(HexColor(LIGHT.line if status is Status.EXCEPTED else color))
                c.rect(x, 0, wide, self._thick, stroke=0, fill=1)
            x += wide


class Counts(Flowable):  # type: ignore[misc]
    def __init__(self, report: Report) -> None:
        super().__init__()
        self._counts = report.score.counts

    def wrap(self, width: float, height: float) -> tuple[float, float]:
        load_fonts()
        self.width = width
        return width, 44

    def draw(self) -> None:
        step = self.width / len(self._counts)
        for i, status in enumerate(SIGN):
            number, x = self._counts[status], i * step
            draw_sign(self.canv, x, 21, 13, status)
            draw_line(self.canv, x + 19, 20, f"{number:,}", Style(SANS_BOLD, 18))
            draw_line(self.canv, x, 4, WORD[status], QUIET)


class SeverityBars(Flowable):  # type: ignore[misc]
    ROW = 17

    def __init__(self, report: Report) -> None:
        super().__init__()
        self._rows = [(s.value.capitalize(), n) for s, n in report.by_severity.items()]

    def wrap(self, width: float, height: float) -> tuple[float, float]:
        load_fonts()
        self.width = width
        return width, self.ROW * len(self._rows)

    def draw(self) -> None:
        most = max((n for _, n in self._rows), default=0) or 1
        room = self.width - 130
        for i, (word, number) in enumerate(self._rows):
            y = self.ROW * (len(self._rows) - 1 - i)
            draw_line(self.canv, 0, y + 4, word, Style())
            self.canv.setFillColor(HexColor(LIGHT.fail))
            if number:
                self.canv.rect(70, y + 3, max(1.5, room * number / most), 8, stroke=0, fill=1)
            draw_line(self.canv, 76 + room * number / most, y + 4, f"{number:,}", STRONG)


class Command(Flowable):  # type: ignore[misc]
    """A command in a box. It is text to copy, and never a link."""

    PAD = 7

    def __init__(self, command: str) -> None:
        super().__init__()
        self._text = clean(shorten(command, 1500))
        self.spaceBefore, self.spaceAfter = 4, 5

    def wrap(self, width: float, height: float) -> tuple[float, float]:
        load_fonts()
        self.width = width
        self._lines = lay_out(self._text, CODE, width - 2 * self.PAD)
        self.height = len(self._lines) * CODE.leading + 2 * self.PAD - 2
        return width, self.height

    def draw(self) -> None:
        self.canv.setFillColor(HexColor(LIGHT.background))
        self.canv.setStrokeColor(HexColor(LIGHT.line))
        self.canv.setLineWidth(0.5)
        self.canv.rect(0, 0, self.width, self.height, stroke=1, fill=1)
        y = self.height - self.PAD - CODE.size + 1
        for line in self._lines:
            draw_line(self.canv, self.PAD, y, line, CODE)
            y -= CODE.leading


class Row(Flowable):  # type: ignore[misc]
    """One finding: its sign, the resource and what was seen."""

    def __init__(self, status: Status | None, name: str, details: Sequence[str]) -> None:
        super().__init__()
        self._status = status
        self._name = clean(shorten(name, LONGEST))
        self._details = [clean(shorten(d, 2 * LONGEST)) for d in details if d]

    def wrap(self, width: float, height: float) -> tuple[float, float]:
        load_fonts()
        self.width = width
        self._left = 15 if self._status else 0
        room = width - self._left
        self._lines = [(line, NAME) for line in lay_out(self._name, NAME, room)]
        for detail in self._details:
            self._lines += [(line, QUIET) for line in lay_out(detail, QUIET, room)]
        self.height = sum(style.leading for _, style in self._lines) + 9
        return width, self.height

    def draw(self) -> None:
        self.canv.setStrokeColor(HexColor(LIGHT.line))
        self.canv.setLineWidth(0.4)
        self.canv.line(0, self.height, self.width, self.height)
        y = self.height - 13
        if self._status:
            draw_sign(self.canv, 0, y - 1, 8.5, self._status)
        for line, style in self._lines:
            draw_line(self.canv, self._left, y, line, style, self.width - self._left)
            y -= style.leading


class PathDiagram(Flowable):  # type: ignore[misc]
    """From the first identity down to what it takes over, with the best place to cut."""

    LEFT = 26

    def __init__(self, path: Takeover) -> None:
        super().__init__()
        self._path = path

    def wrap(self, width: float, height: float) -> tuple[float, float]:
        load_fonts()
        self.width = width
        room = width - self.LEFT - 12
        path = self._path
        self._boxes = [path.origin, *(s.becomes for s in path.steps)]
        if self._boxes[-1] != path.target:
            self._boxes.append(path.what)
        else:
            self._boxes[-1] = path.what
        bold = Style(NAME.font, 8.6, 12)
        self._names = [lay_out(clean(shorten(b, LONGEST)), bold, room) for b in self._boxes]
        self._bold = bold
        self._links = []
        for i, step in enumerate(path.steps):
            lines = [(x, QUIET) for x in lay_out(_verb(step.text), QUIET, room)]
            because = clean(shorten(f"because {step.grant}", LONGEST))
            lines += [(x, QUIET) for x in lay_out(because, QUIET, room)]
            if step.doubt:
                doubt = clean(shorten(f"uncertain: {step.doubt}", LONGEST))
                lines += [(x, Style(size=8.5, leading=12, color=LIGHT.unknown)) for x in
                          lay_out(doubt, QUIET, room)]  # fmt: skip
            if i == path.cut:
                more = f", it closes {path.cut_closes} paths" if path.cut_closes > 1 else ""
                cut = Style(SANS_BOLD, 9, 14, LIGHT.fail)
                lines.insert(0, (f"Cut here{more}", cut))
            self._links.append(lines)
        if len(self._boxes) > len(path.steps) + 1:
            text = f"has {path.final.role} on {path.final.node}, and controls"
            self._links.append([(x, QUIET) for x in lay_out(clean(text), QUIET, room)])
        self.height = sum(self._box_height(n) for n in self._names) + sum(
            self._link_height(link) for link in self._links
        )
        return width, self.height

    @staticmethod
    def _box_height(lines: list[str]) -> float:
        return len(lines) * 12 + 10

    @staticmethod
    def _link_height(lines: list[tuple[str, Style]]) -> float:
        return sum(style.leading for _, style in lines) + 12

    def draw(self) -> None:
        c, y = self.canv, self.height
        for i, lines in enumerate(self._names):
            tall = self._box_height(lines)
            y -= tall
            last = i == len(self._names) - 1
            c.setStrokeColor(HexColor(LIGHT.fail if last else LIGHT.text))
            c.setFillColor(HexColor(LIGHT.panel))
            c.setLineWidth(1.4 if last else 0.8)
            c.rect(0, y, self.width, tall, stroke=1, fill=1)
            at = y + tall - 14
            for line in lines:
                draw_line(c, 10, at, line, self._bold, self.width - 20)
                at -= 12
            if last:
                break
            link = self._links[i]
            tall = self._link_height(link)
            cut = i == self._path.cut
            c.setStrokeColor(HexColor(LIGHT.fail if cut else LIGHT.text))
            c.setLineWidth(1)
            if cut:
                c.setDash(3, 3)
            c.line(12, y, 12, y - tall + 5)
            c.setDash()
            c.setFillColor(HexColor(LIGHT.fail if cut else LIGHT.text))
            tip = c.beginPath()
            tip.moveTo(8.5, y - tall + 6)
            tip.lineTo(15.5, y - tall + 6)
            tip.lineTo(12, y - tall)
            tip.close()
            c.drawPath(tip, stroke=0, fill=1)
            if cut:
                middle = y - tall / 2
                c.setLineWidth(1.6)
                c.line(6, middle - 4, 18, middle + 4)
            at = y - 14
            for text, style in link:
                draw_line(c, self.LEFT, at, text, style, self.width - self.LEFT)
                at -= style.leading
            y -= tall


def _verb(text: str) -> str:
    return clean(shorten(text, LONGEST))


def draw_logo(canvas: Any, path: Path, right: float, top: float, size: float) -> None:
    image = ImageReader(str(path))
    wide, tall = image.getSize()
    scale = min(size * 3.5 / wide, size / tall)
    canvas.drawImage(image, right - wide * scale, top - tall * scale, wide * scale, tall * scale,
                     mask="auto")  # fmt: skip


__all__ = ["Command", "Counts", "PathDiagram", "ResultBar", "Row", "SeverityBars", "width_of"]
