"""Write the logo files: uv run --with fonttools python tools/brand.py docs/brand

Text becomes outlines, so that the pictures look the same on every computer.
"""

import sys
from pathlib import Path

from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen
from fontTools.ttLib import TTFont

from gcpguard.mark import svg_shapes
from gcpguard.palette import DARK, LIGHT, Palette

FONTS = Path(__file__).parent.parent / "src/gcpguard/export/fonts"
AMBER = {DARK: DARK.unknown, LIGHT: "#d08a00"}


def words(text: str, x: float, y: float, size: float, weight: str, tight: float = 0) -> str:
    """One line of text as an outline. y is the line that the letters stand on."""
    font = TTFont(FONTS / f"IBMPlexSans-{weight}.ttf")
    glyphs, names, scale = font.getGlyphSet(), font.getBestCmap(), size / font["head"].unitsPerEm
    pen = SVGPathPen(glyphs, ntos=lambda n: f"{n:.1f}".removesuffix(".0"))
    for letter in text:
        glyph = glyphs[names[ord(letter)]]
        glyph.draw(TransformPen(pen, (scale, 0, 0, -scale, x, y)))
        x += glyph.width * scale + tight
    return pen.getCommands()


def picture(wide: int, tall: int, content: str, title: str) -> str:
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {wide} {tall}" role="img">'
        f"<title>{title}</title>{content}</svg>\n"
    )


def banner(palette: Palette) -> str:
    goose = svg_shapes(palette.text, AMBER[palette], palette.background)
    lines = (
        f'<path fill="{palette.text}" d="{words("gcpguard", 420, 184, 150, "SemiBold", -4)}"/>'
        f'<path fill="{palette.text}" '
        f'd="{words("See who can take over your Google Cloud.", 428, 272, 36, "Regular")}"/>'
        f'<path fill="{palette.unknown}" '
        f'd="{words("And what your scan could not see.", 428, 322, 36, "Regular")}"/>'
    )
    return picture(
        1280, 400,
        f'<rect width="1280" height="400" rx="20" fill="{palette.background}"/>'
        f'<g transform="translate(76 52) scale(.578)">{goose}</g>{lines}',
        "gcpguard: see who can take over your Google Cloud, and what your scan could not see",
    )  # fmt: skip


def social() -> str:
    """GitHub shows this picture when somebody shares a link. It needs 1280 by 640."""
    goose = svg_shapes(DARK.text, AMBER[DARK], DARK.background)
    return picture(
        1280, 640,
        f'<rect width="1280" height="640" fill="{DARK.background}"/>'
        f'<g transform="translate(84 130) scale(.74)">{goose}</g>'
        f'<path fill="{DARK.text}" d="{words("gcpguard", 520, 272, 150, "SemiBold", -4)}"/>'
        f'<path fill="{DARK.text}" '
        f'd="{words("See who can take over", 528, 374, 46, "Regular")}'
        f'{words("your Google Cloud.", 528, 430, 46, "Regular")}"/>'
        f'<path fill="{AMBER[DARK]}" '
        f'd="{words("And what your scan could not see.", 528, 494, 40, "Regular")}"/>',
        "gcpguard",
    )  # fmt: skip


def main() -> None:
    folder = Path(sys.argv[1])
    folder.mkdir(parents=True, exist_ok=True)
    files = {
        "banner-dark.svg": banner(DARK),
        "banner-light.svg": banner(LIGHT),
        "logo-dark.svg": picture(512, 512, svg_shapes(DARK.text, AMBER[DARK], DARK.background), "gcpguard"),
        "logo-light.svg": picture(512, 512, svg_shapes(LIGHT.text, AMBER[LIGHT], "#ffffff"), "gcpguard"),
        "icon.svg": picture(
            512, 512,
            f'<rect width="512" height="512" rx="112" fill="{DARK.background}"/>'
            f'<g transform="translate(64 62) scale(.75)">'
            f"{svg_shapes(DARK.text, AMBER[DARK], DARK.background)}</g>",
            "gcpguard",
        ),
        "social-preview.svg": social(),
    }  # fmt: skip
    for name, text in files.items():
        (folder / name).write_text(text, encoding="utf-8", newline="\n")
    print(f"{len(files)} pictures")


if __name__ == "__main__":
    main()
