"""The logo is drawn by three different programs, so its shape must stay simple."""

import re
import xml.etree.ElementTree as ET

import pytest

from gcpguard import mark
from gcpguard.palette import DARK


@pytest.mark.parametrize("outline", [mark.BODY, mark.BEAK, mark.WING])
def test_the_pdf_can_draw_every_command(outline: str) -> None:
    assert set(re.findall(r"[A-Za-z]", outline)) <= set("MLCZ")
    numbers = [float(n) for n in re.findall(r"\d+", outline)]
    assert min(numbers) >= 0 and max(numbers) <= mark.SIZE


def test_the_svg_is_well_formed() -> None:
    shapes = mark.svg_shapes(DARK.text, DARK.unknown, DARK.background)
    assert len(ET.fromstring(f"<svg>{shapes}</svg>")) == 3  # noqa: S314 - our own text


def test_the_bird_works_in_the_simplest_terminal() -> None:
    assert mark.TEXT.isascii()
