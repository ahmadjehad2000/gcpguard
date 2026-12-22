"""The logo: a goose in the shape of a G.

In the Roman legend the watchdogs stayed silent, and the geese raised the alarm.
The stripes on the wing stand for what could not be seen.
"""

from typing import Final

SIZE: Final = 512
# Only M, L, C and Z with absolute numbers, so that the PDF can draw the same shapes.
BODY: Final = (
    "M348 58 C324 42 294 36 262 36 C132 36 44 140 44 264 C44 390 144 478 264 478 "
    "C386 478 468 396 468 250 L434 250 L410 306 C392 358 344 384 274 384 "
    "C196 384 142 334 142 262 C142 194 186 142 250 132 C278 170 336 170 362 132 Z"
)
BEAK: Final = "M340 57 L484 42 L359 98 L340 98 Z M340 102 L360 102 L464 148 L350 134 Z"
WING: Final = (
    "M254 250 L294 250 L270 306 L230 306 Z M314 250 L354 250 L330 306 L290 306 Z "
    "M374 250 L414 250 L390 306 L350 306 Z"
)
EYE: Final = (312, 90, 16)  # x, y and radius of a hole in the head
# The same bird for places that only have letters.
TEXT: Final = "(o>"


def svg_shapes(body: str, accent: str, hole: str) -> str:
    """The shapes for an SVG of 512 by 512. The colors are ours, never from a scan."""
    x, y, radius = EYE
    return (
        # The beak comes first and reaches under the head, so that no gap can show.
        f'<path fill="{accent}" d="{BEAK} {WING}"/><path fill="{body}" d="{BODY}"/>'
        f'<circle fill="{hole}" cx="{x}" cy="{y}" r="{radius}"/>'
    )
