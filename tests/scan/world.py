"""A fake Google Cloud with a virtual clock."""

import asyncio
from collections.abc import Callable
from dataclasses import dataclass, field

from gcpguard.scan.units import Page
from gcpguard.store import Asset, Unit


class FakeClock:
    def __init__(self) -> None:
        self.time = 1000.0
        self.slept: list[float] = []

    def now(self) -> float:
        return self.time

    async def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.time += seconds
        await asyncio.sleep(0)


async def direct_call[**P, T](function: Callable[P, T], *args: P.args, **kwargs: P.kwargs) -> T:
    """Instead of a thread, so that runs repeat exactly."""
    await asyncio.sleep(0)
    return function(*args, **kwargs)


def item(name: str, data_type: str = "t/T") -> Asset:
    return Asset(name, data_type, "", (), {})


@dataclass
class ScriptedRoute:
    """Answers each call with the next scripted page or error."""

    script: list[Page | Exception]
    name: str = "inventory"
    api: str = "cloudasset"
    weaker: str = ""
    only: Callable[[Unit], bool] = lambda unit: True
    calls: list[tuple[str, str]] = field(default_factory=list)

    def weakness(self, unit: Unit) -> str:
        return self.weaker

    def accepts(self, unit: Unit) -> bool:
        return self.only(unit)

    def fetch(self, unit: Unit, token: str, read_time: str) -> Page:
        self.calls.append((unit.scope, token))
        answer = self.script.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer
