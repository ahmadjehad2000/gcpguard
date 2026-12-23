"""Read every unit, whatever goes wrong, and never pretend that something was read."""

import asyncio
import json
import logging
import random
from collections import deque
from collections.abc import Awaitable, Callable, Iterable, Sequence
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any

from gcpguard.scan.errors import ErrorKind, Failure, classify
from gcpguard.scan.limiter import (
    PUBLISHED_QUOTA,
    CircuitOpen,
    Clock,
    Limiter,
    RealClock,
)
from gcpguard.scan.units import ListChanged, NotHere, Page, Route, Split
from gcpguard.store import FINAL, Snapshot, TokenRepeated, Unit, UnitState

log = logging.getLogger(__name__)

MAX_ATTEMPTS = 6
_LOOK_UP = 0.2  # seconds after which a request to stop is seen, however slow Google is
MAX_RATE_LIMITS = 12
RESUME = "run gcpguard scan --resume"
WALLS = "blocked by a security policy"  # where the snapshot keeps them
HOW_TO_CLEAR = {
    ErrorKind.TEMPORARY: f"Google's service was failing; {RESUME} later",
    ErrorKind.RATE_LIMIT: f"the quota was used up; {RESUME} later",
    ErrorKind.DENIED: "run gcpguard doctor to see the missing permission",
    ErrorKind.API_OFF: "an administrator can enable this API; gcpguard never does",
    ErrorKind.POLICY_BLOCK: "ask the policy's owner for read access; gcpguard never goes around it",
    ErrorKind.OTHER: f"{RESUME}; if it repeats, report it with the event log",
}


class Outcome(StrEnum):
    FINISHED = "finished"
    TIME_UP = "time limit reached"
    STOPPED = "stopped"
    SIGN_IN_EXPIRED = "sign-in expired"


class _Halt(Exception):
    """Stop working now and keep everything as it is."""


class _Reroute(Exception):
    def __init__(self, failure: Failure) -> None:
        self.failure = failure


async def in_thread[**P, T](function: Callable[P, T], *args: P.args, **kwargs: P.kwargs) -> T:
    return await asyncio.to_thread(function, *args, **kwargs)


def _no_split(unit: Unit) -> Split | None:
    return None


def _nothing_new(unit: Unit) -> Iterable[Unit]:
    return ()


class Engine:
    def __init__(
        self,
        snapshot: Snapshot,
        routes: Sequence[Route],
        *,
        split: Callable[[Unit], Split | None] = _no_split,
        expand: Callable[[Unit], Iterable[Unit]] = _nothing_new,
        parallel: int = 4,
        max_seconds: float | None = None,
        clock: Clock | None = None,
        limiter: Limiter | None = None,
        call: Callable[..., Awaitable[Any]] = in_thread,
        rng: random.Random | None = None,
        walls: set[tuple[str, str]] | None = None,
    ) -> None:
        self._snap = snapshot
        self._routes = routes
        self._split = split
        self._expand = expand
        self._parallel = parallel
        self._clock = clock or RealClock()
        self._limiter = limiter or Limiter(PUBLISHED_QUOTA, self._clock)
        self._call = call
        self._rng = rng or random.Random()  # noqa: S311 - waiting times, not secrets
        self._deadline = None if max_seconds is None else self._clock.now() + max_seconds
        self._outcome = Outcome.FINISHED
        self._queue: deque[Unit] = deque()
        self._refused: dict[tuple[str, ...], Failure] = {}
        self._restarted: set[str] = set()
        self._known: set[str] = set()
        # Data type and scope that a security policy closed. Shared with the routes, because one
        # route may need a list that another unit was refused.
        self._walls = walls if walls is not None else set()

    # --- control

    def stop(self) -> None:
        self._halt(Outcome.STOPPED)

    def _halt(self, outcome: Outcome) -> None:
        if self._outcome is Outcome.FINISHED:
            self._outcome = outcome

    def _check(self) -> None:
        if self._deadline is not None and self._clock.now() >= self._deadline:
            self._halt(Outcome.TIME_UP)
        if self._outcome is not Outcome.FINISHED:
            raise _Halt

    async def _wait(self, seconds: float) -> None:
        """Sleep in short steps, so that a stop request never waits long."""
        end = self._clock.now() + seconds
        if self._deadline is not None and end >= self._deadline:
            self._halt(Outcome.TIME_UP)
        while (left := end - self._clock.now()) > 0:
            self._check()
            await self._clock.sleep(min(left, 0.5) if isinstance(self._clock, RealClock) else left)
        self._check()

    async def run(self) -> Outcome:
        # A stop may have come between the end of a unit and the start of what it revealed.
        for unit in self._snap.units(UnitState.COMPLETE, UnitState.PARTIAL):
            self._add(self._expand(unit), queue=False)
        self._queue.extend(
            u for u in self._snap.units() if self._snap.state(u) not in (*FINAL, UnitState.SPLIT)
        )
        busy: set[asyncio.Task[None]] = set()
        try:
            while self._queue or busy:
                while (
                    self._queue and len(busy) < self._parallel and self._outcome is Outcome.FINISHED
                ):
                    busy.add(asyncio.create_task(self._work(self._queue.popleft())))
                if not busy:
                    break
                done, busy = await asyncio.wait(
                    busy, timeout=_LOOK_UP, return_when=asyncio.FIRST_COMPLETED
                )
                for task in done:
                    task.result()
                if self._outcome is not Outcome.FINISHED:
                    break  # a question that is still open is asked again when the scan goes on
        finally:
            for task in busy:
                task.cancel()
            await asyncio.gather(*busy, return_exceptions=True)
        return self._outcome

    # --- one unit

    def _tell_progress(self) -> None:
        total, over = self._snap.progress()
        self._snap.tell("", "units", str(total))
        self._snap.tell("", "finished", str(over))

    async def _work(self, unit: Unit) -> None:
        try:
            self._check()
            await self._read_by_any_route(unit)
        except _Halt:
            return
        if self._snap.state(unit) in (UnitState.COMPLETE, UnitState.PARTIAL):
            self._add(self._expand(unit))
        self._tell_progress()

    def _add(self, units: Iterable[Unit], *, queue: bool = True) -> None:
        if not self._known:
            self._known = {unit.id for unit in self._snap.units()}
        fresh = [unit for unit in units if unit.id not in self._known]
        if fresh:
            self._snap.add_units(fresh)
            self._known.update(unit.id for unit in fresh)
            if queue:
                self._queue.extend(fresh)

    async def _read_by_any_route(self, unit: Unit) -> None:
        if (unit.data_type, unit.scope) in self._walls:
            wall = Failure(ErrorKind.POLICY_BLOCK, "seen while reading something else")
            self._fail(unit, UnitState.BLOCKED, wall)
            return
        routes = [route for route in self._routes if route.accepts(unit)]
        current = self._snap.route(unit)
        start = next((i for i, route in enumerate(routes) if route.name == current), 0)
        last: Failure | None = None
        for i, route in enumerate(routes[start:], start):
            try:
                await self._read(unit, route)
                return
            except NotHere as proof:
                self._snap.finish(
                    unit, UnitState.OFF, missing=proof.reason, how_to_clear=proof.how_to_clear
                )
                return
            except _Reroute as reroute:
                last = reroute.failure
                following = routes[i + 1].name if i + 1 < len(routes) else "smaller scopes"
                self._snap.log(unit.id, "reroute", f"{route.name}: {last}; next: {following}")
        split = self._split(unit)
        if split and split.units:
            self._snap.split(unit, split.units, hidden=split.hidden)
            self._known.update(part.id for part in split.units)
            self._queue.extend(split.units)
            return
        if last is None:
            last = Failure(ErrorKind.OTHER, "no way to read this data type")
        self._fail(unit, UnitState.FAILED, last)

    def _fail(self, unit: Unit, state: UnitState, failure: Failure) -> None:
        self._snap.finish(
            unit,
            state,
            missing=f"{unit.data_type} in {unit.scope}: {failure}",
            how_to_clear=HOW_TO_CLEAR.get(failure.kind, RESUME),
        )
        self._snap.log(unit.id, state, str(failure))

    async def _read(self, unit: Unit, route: Route) -> None:
        moment = (datetime.now(UTC) - timedelta(minutes=1)).isoformat(timespec="seconds")
        self._snap.begin(unit, route=route.name, read_time=moment)
        while True:
            self._check()
            token = self._snap.position(unit)
            try:
                page = await self._fetch(unit, route, token)
            except ListChanged:
                self._snap.restart(unit)
                self._snap.log(unit.id, "restart", "something appeared or vanished since the stop")
                self._snap.begin(unit, route=route.name, read_time=moment)
                continue
            except _Unreadable as error:
                failure = error.failure
                if failure.kind is ErrorKind.POLICY_BLOCK:
                    self._walls.add((unit.data_type, unit.scope))
                    # Saved first: after a kill, nobody may forget the wall.
                    self._snap.set_meta(WALLS, json.dumps(sorted(self._walls)))
                    self._fail(unit, UnitState.BLOCKED, failure)
                    return
                if failure.invalid_argument and token and unit.id not in self._restarted:
                    # Page positions expire. Pages of two different listings must not mix.
                    self._restarted.add(unit.id)
                    self._snap.restart(unit)
                    self._snap.log(unit.id, "restart", "the saved page position expired")
                    self._snap.begin(unit, route=route.name, read_time=moment)
                    continue
                self._fail(unit, UnitState.FAILED, failure)
                return
            weakness = route.weakness(unit)
            try:
                self._snap.save_page(
                    unit,
                    page.assets,
                    next_token=page.next_token,
                    gap=page.gap,
                    weakness=f"{unit.data_type} in {unit.scope}: {weakness}" if weakness else "",
                    how_to_clear="give the scanner access to Cloud Asset Inventory",
                    # Every scope has at least one grant: nothing means that something is hidden.
                    never_empty=unit.content == "IAM_POLICY",
                )
            except TokenRepeated:
                self._fail(
                    unit, UnitState.FAILED, Failure(ErrorKind.OTHER, "repeated page position")
                )
                return
            if not page.next_token:
                return

    def _refusals(self, unit: Unit, route: Route) -> tuple[tuple[str, ...], tuple[str, ...]]:
        return (route.name, unit.scope, unit.content), (route.api, "off", unit.scope)

    async def _fetch(self, unit: Unit, route: Route, token: str) -> Page:
        denied, api_off = self._refusals(unit, route)
        attempts = limits = 0
        while True:
            for key in (denied, api_off):
                if key in self._refused:
                    raise _Reroute(self._refused[key])
            try:
                await self._limiter.acquire(route.api, self._wait)
            except CircuitOpen:
                raise _Reroute(Failure(ErrorKind.TEMPORARY, f"{route.api} keeps failing")) from None
            self._check()
            try:
                page: Page = await self._call(route.fetch, unit, token, self._snap.read_time(unit))
            except (NotHere, ListChanged):
                raise
            except Exception as error:
                failure = classify(error)
                if failure.kind is ErrorKind.OTHER:
                    log.debug("unit %s failed", unit.id, exc_info=True)
            else:
                self._limiter.succeeded(route.api)
                return page
            match failure.kind:
                case ErrorKind.TEMPORARY:
                    attempts += 1
                    self._limiter.failed(route.api)
                    if attempts >= MAX_ATTEMPTS:
                        raise _Reroute(failure)
                    pause = 0.5 + self._rng.uniform(0, 2**attempts)
                    self._snap.log(unit.id, "wait", f"{failure}; {pause:.0f} s")
                    await self._wait(pause)
                case ErrorKind.RATE_LIMIT:
                    limits += 1
                    if limits > MAX_RATE_LIMITS:
                        raise _Reroute(failure)
                    guess = min(120.0, 5 * 2**limits) * self._rng.uniform(0.5, 1)
                    pause = guess if failure.retry_after is None else failure.retry_after
                    self._limiter.rate_limited(route.api, pause)
                    self._snap.log(unit.id, "wait", f"{failure}; {pause:.0f} s, half speed")
                case ErrorKind.DENIED:
                    self._refused[denied] = failure
                    raise _Reroute(failure)
                case ErrorKind.API_OFF:
                    self._refused[api_off] = failure
                    raise _Reroute(failure)
                case ErrorKind.AUTH_EXPIRED:
                    self._halt(Outcome.SIGN_IN_EXPIRED)
                    raise _Halt
                case _:
                    raise _Unreadable(failure)


class _Unreadable(Exception):
    def __init__(self, failure: Failure) -> None:
        self.failure = failure
