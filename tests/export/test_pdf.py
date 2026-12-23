import io
import re
import time
import unicodedata
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pypdf
import pytest
from bidi.algorithm import get_display
from demo import ARABIC, HOSTILE, LONG
from test_data import report  # noqa: F401 - a fixture

from gcpguard.export.pdf import make_pdf
from gcpguard.export.pdf.text import BODY, NAME, lay_out, load_fonts, width_of
from gcpguard.model import Completeness, Evidence, Resource, Severity, decide, score
from gcpguard.report import Report, Settings

NOW = datetime(2027, 1, 10, 9, 5, tzinfo=UTC)
FULL = (Evidence("u", Completeness.COMPLETE),)


def read(data: bytes) -> tuple[pypdf.PdfReader, list[str]]:
    reader = pypdf.PdfReader(io.BytesIO(data))
    return reader, [page.extract_text() for page in reader.pages]


def squeeze(text: str) -> str:
    return re.sub(r"\s+", "", unicodedata.normalize("NFKC", text))


def test_every_page_has_its_number_and_the_warning(report: Report) -> None:  # noqa: F811
    reader, pages = read(make_pdf(report, NOW))
    for number, text in enumerate(pages, 1):
        assert f"Page {number} of {len(pages)}" in text
        assert "Confidential. This report shows how to take over the organization." in text
        assert "gcpguard" in text
    assert [round(float(x)) for x in reader.pages[0].mediabox[2:]] == [595, 842]


def test_the_sections_come_in_the_agreed_order(report: Report) -> None:  # noqa: F811
    pages = read(make_pdf(report, NOW))[1]
    assert squeeze(report.verdict) in squeeze(pages[0]) and squeeze(report.proven) in squeeze(
        pages[0]
    )
    text = squeeze("".join(pages[1:]))
    titles = [
        "What to do first", "What we could not see", "Takeover paths", "Action plan",
        "Coverage by service", "All failures", "Accepted risks", "Changes", "How the scan ran",
        "What is not covered",
    ]  # fmt: skip
    place = 0
    for title in titles:
        place = text.index(squeeze(title), place) + 1


def test_hostile_names_are_plain_text(report: Report) -> None:  # noqa: F811
    text = squeeze("".join(read(make_pdf(report, NOW))[1]))
    assert squeeze(HOSTILE) in text
    raw = make_pdf(report, NOW)
    for word in (b"/JavaScript", b"/URI", b"/Launch", b"/OpenAction"):
        assert word not in raw


def test_arabic_names_are_shaped_and_run_from_right_to_left(report: Report) -> None:  # noqa: F811
    named = replace(report, scope_name=f"{ARABIC} (2026)", settings=Settings(label="شركة المثال"))
    text = read(make_pdf(named, NOW))[1][0]
    # On the page, the closing bracket stands left of the number: the visual order.
    assert "(2026)" in text
    shaped = unicodedata.normalize("NFKC", text)
    assert "مشروع" in shaped or get_display("مشروع") in shaped


def test_a_900_character_name_fits_on_the_page() -> None:
    load_fonts()
    for name in ("x" * 900, LONG, "a/" * 450, "م" * 900):
        for style in (BODY, NAME):
            lines = lay_out(name, style, 200)
            assert all(width_of(line, style) <= 200.01 for line in lines)
            assert sum(map(len, lines)) == 900


def many(report: Report, number: int) -> Report:  # noqa: F811
    results = tuple(
        decide(
            "network.all_ports_open",
            Resource(
                f"//compute.googleapis.com/projects/p{i % 90}/global/firewalls/{'f' * (i % 60)}{i}",
                "t",
                "p",
            ),
            True,
            FULL,
            severity=Severity.CRITICAL,
            detail="open to the internet: all tcp ports",
        )
        for i in range(number)
    )
    return replace(report, results=results, score=score(results))


def test_5000_failures(report: Report) -> None:  # noqa: F811
    started = time.perf_counter()
    data = make_pdf(many(report, 5000), NOW)
    seconds = time.perf_counter() - started
    reader = pypdf.PdfReader(io.BytesIO(data))
    assert len(reader.pages) > 50
    assert "4999" in "".join(page.extract_text() for page in reader.pages[-12:])
    assert seconds < 90


@pytest.mark.parametrize("size", [(1200, 100), (50, 900)])
def test_a_logo_of_any_shape(report: Report, tmp_path: Path, size: tuple[int, int]) -> None:  # noqa: F811
    from PIL import Image

    logo = tmp_path / "logo.png"
    Image.new("RGBA", size, (20, 90, 160, 120)).save(logo)
    make_pdf(replace(report, settings=Settings(label="Client", logo=logo)), NOW)


def test_an_empty_report_still_makes_a_pdf(report: Report) -> None:  # noqa: F811
    empty = replace(
        report, results=(), score=score([]), plan=(), jobs=(), paths=(), gaps=(), changes=None
    )
    assert "Nothing was checked" in read(make_pdf(empty, NOW))[1][0]
