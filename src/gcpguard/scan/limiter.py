"""Stay polite: at most half of the published quota, and leave a failing API alone."""

import asyncio
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import ClassVar, Protocol

# Requests per minute and project, from the quota page of each service (see docs/decisions.md).
PUBLISHED_QUOTA: Mapping[str, int] = {"cloudasset": 100}
UNPUBLISHED_QUOTA = 240


class CircuitOpen(RuntimeError):
    """This API failed so often that asking again in this run is pointless."""


class Clock(Protocol):
    def now(self) -> float: ...
    async def sleep(self, seconds: float) -> None: ...


class RealClock:
    def now(self) -> float:
        return time.monotonic()

    async def sleep(self, seconds: float) -> None:
        await asyncio.sleep(seconds)


@dataclass
class _Api:
    cap: float
    rate: float
    next_slot: float = 0.0
    failures: int = 0
    trips: int = 0
    successes: int = 0


class Limiter:
    SHARE: ClassVar = 0.5
    TRIP_AFTER: ClassVar = 12
    MAX_TRIPS: ClassVar = 3
    COOLDOWN: ClassVar = 30.0
    RECOVER_AFTER: ClassVar = 100

    def __init__(self, quota: Mapping[str, int], clock: Clock) -> None:
        self._quota = quota
        self._clock = clock
        self._apis: dict[str, _Api] = {}

    def _api(self, name: str) -> _Api:
        if name not in self._apis:
            cap = self._quota.get(name, UNPUBLISHED_QUOTA) * self.SHARE
            self._apis[name] = _Api(cap, cap)
        return self._apis[name]

    def rate(self, name: str) -> float:
        return self._api(name).rate

    async def acquire(self, name: str, sleep: Callable[[float], Awaitable[object]]) -> bool:
        """Wait for a turn. Returns False when the wait was refused by `sleep`."""
        api = self._api(name)
        while True:
            if api.trips > self.MAX_TRIPS:
                raise CircuitOpen(name)
            now = self._clock.now()
            if api.next_slot <= now:
                api.next_slot = now + 60.0 / api.rate
                return True
            if await sleep(api.next_slot - now) is False:
                return False

    def succeeded(self, name: str) -> None:
        api = self._api(name)
        api.failures = api.trips = 0
        api.successes += 1
        if api.successes >= self.RECOVER_AFTER and api.rate < api.cap:
            api.rate, api.successes = min(api.cap, api.rate * 2), 0

    def rate_limited(self, name: str, wait: float) -> None:
        api = self._api(name)
        api.rate, api.successes = max(1.0, api.rate / 2), 0
        api.next_slot = max(api.next_slot, self._clock.now() + wait)

    def failed(self, name: str) -> None:
        api = self._api(name)
        api.failures += 1
        if api.failures >= self.TRIP_AFTER:
            api.failures = 0
            api.trips += 1
            pause = self.COOLDOWN * 2 ** (api.trips - 1)
            api.next_slot = max(api.next_slot, self._clock.now() + pause)
