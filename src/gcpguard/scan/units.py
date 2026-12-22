"""What the engine works with: pages, routes and splits."""

from dataclasses import dataclass
from typing import Protocol

from gcpguard.store import Asset, Unit


@dataclass(frozen=True, slots=True)
class Page:
    assets: tuple[Asset, ...]
    next_token: str = ""
    gap: str = ""  # places that did not answer although the call succeeded


class NotHere(Exception):
    """Proof that there is nothing to read here, for example a service that is switched off.

    This is not the same as an empty listing: what may be left over was not seen.
    """

    def __init__(self, reason: str, how_to_clear: str) -> None:
        super().__init__(reason)
        self.reason = reason
        self.how_to_clear = how_to_clear


class ListChanged(Exception):
    """What a saved position points into is not the same any more. Start this unit again."""


class Route(Protocol):
    """One way to read a unit. It may only read, and always with the scanner's own identity."""

    @property
    def name(self) -> str: ...
    @property
    def api(self) -> str:
        """The API whose quota and health this route shares."""
        ...

    def weakness(self, unit: Unit) -> str:
        """Why this route sees less than Asset Inventory. Empty when it sees everything."""
        ...

    def accepts(self, unit: Unit) -> bool: ...
    def fetch(self, unit: Unit, token: str, read_time: str) -> Page: ...


@dataclass(frozen=True, slots=True)
class Split:
    """The same data, asked for in smaller scopes."""

    units: tuple[Unit, ...]
    hidden: str = ""  # what these scopes together would still miss
