import random
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from errors_for_tests import rpc
from google.api_core import exceptions as g
from google.auth.exceptions import RefreshError
from world import FakeClock, ScriptedRoute, direct_call, item

from gcpguard.scan.engine import Engine, Outcome
from gcpguard.scan.units import Page, Split
from gcpguard.store import Snapshot, Unit, UnitState

ORG = Unit("t/T", "RESOURCE", "organizations/1")
P1, P2 = Unit("t/T", "RESOURCE", "projects/1"), Unit("t/T", "RESOURCE", "projects/2")


@pytest.fixture
def snap(tmp_path: Path) -> Iterator[Snapshot]:
    with Snapshot.create(tmp_path / "s.sqlite", scope="organizations/1") as snapshot:
        yield snapshot


def engine(snap: Snapshot, *routes: ScriptedRoute, **options: Any) -> Engine:
    clock = options.pop("clock", None) or FakeClock()
    return Engine(snap, routes, clock=clock, call=direct_call, rng=random.Random(1), **options)


def names(snap: Snapshot) -> list[str]:
    return [a.name for a in snap.assets("t/T")[0]]


async def test_rate_limit_continues_from_the_same_page(snap: Snapshot) -> None:
    snap.add_units([ORG])
    route = ScriptedRoute(
        [
            Page((item("a"),), "t2"),
            rpc(g.ResourceExhausted, "RATE_LIMIT_EXCEEDED", retry_after=33),
            Page((item("b"),), ""),
        ]
    )
    clock = FakeClock()
    assert await engine(snap, route, clock=clock).run() is Outcome.FINISHED
    assert [token for _, token in route.calls] == ["", "t2", "t2"]
    assert max(clock.slept) >= 33
    assert names(snap) == ["a", "b"]


async def test_temporary_errors_get_six_attempts_with_growing_waits(snap: Snapshot) -> None:
    snap.add_units([P1])
    route = ScriptedRoute([rpc(g.ServiceUnavailable)] * 6)
    direct = ScriptedRoute([Page((item("a"),))], name="direct", api="run", weaker="no history")
    assert await engine(snap, route, direct).run() is Outcome.FINISHED
    assert (len(route.calls), len(direct.calls)) == (6, 1)
    assert snap.state(P1) is UnitState.PARTIAL
    assert "no history" in snap.assets("t/T")[1][0].missing
    assert any(kind == "reroute" for _, _, kind, _ in snap.events())


@pytest.mark.parametrize("reason", ["IAM_PERMISSION_DENIED", "SERVICE_DISABLED"])
async def test_refusals_are_not_retried_but_rerouted(snap: Snapshot, reason: str) -> None:
    snap.add_units([P1])
    route = ScriptedRoute([rpc(g.PermissionDenied, reason)])
    direct = ScriptedRoute([Page((item("a"),))], name="direct", api="run")
    await engine(snap, route, direct).run()
    assert (len(route.calls), len(direct.calls)) == (1, 1)
    assert snap.state(P1) is UnitState.COMPLETE


async def test_a_policy_block_stops_every_route(snap: Snapshot) -> None:
    snap.add_units([ORG])
    route = ScriptedRoute([rpc(g.PermissionDenied, "SECURITY_POLICY_VIOLATED")])
    direct = ScriptedRoute([], name="direct", api="run")

    def split(unit: Unit) -> Split:
        raise AssertionError("a blocked unit must not be split")

    await engine(snap, route, direct, split=split).run()
    assert (len(route.calls), len(direct.calls)) == (1, 0)
    assert snap.state(ORG) is UnitState.BLOCKED
    await engine(snap, route, direct, split=split).run()  # also after a resume
    assert (len(route.calls), len(direct.calls)) == (1, 0)


async def test_a_denied_scope_is_split_into_projects(snap: Snapshot) -> None:
    snap.add_units([ORG])
    route = ScriptedRoute(
        [
            rpc(g.PermissionDenied, "IAM_PERMISSION_DENIED"),
            Page((item("a"),)),
            rpc(g.NotFound),
        ]
    )
    split = lambda u: Split((P1, P2)) if u == ORG else None  # noqa: E731
    await engine(snap, route, split=split, parallel=1).run()
    assert names(snap) == ["a"]
    evidence = snap.assets("t/T")[1]
    assert [e.complete for e in evidence] == [True, False]
    assert "projects/2" in evidence[1].unit_id


async def test_a_split_with_hidden_projects_is_never_complete(snap: Snapshot) -> None:
    snap.add_units([ORG])
    route = ScriptedRoute([rpc(g.PermissionDenied), Page((item("a"),))])
    await engine(
        snap,
        route,
        split=lambda u: (
            Split((P1,), "projects in folders/9 could not be listed") if u == ORG else None
        ),
    ).run()
    gaps = [e for e in snap.assets("t/T")[1] if not e.complete]
    assert [gap.missing for gap in gaps] == ["projects in folders/9 could not be listed"]


async def test_a_refused_scope_is_asked_only_once_for_all_types(snap: Snapshot) -> None:
    units = [Unit(f"t/{n}", "RESOURCE", "projects/1") for n in range(30)]
    snap.add_units(units)
    route = ScriptedRoute([rpc(g.PermissionDenied, "IAM_PERMISSION_DENIED")] * 30)
    await engine(snap, route, parallel=1).run()
    assert len(route.calls) == 1
    assert {snap.state(u) for u in units} == {UnitState.FAILED}


async def test_repeated_page_token_fails_only_that_unit(snap: Snapshot) -> None:
    snap.add_units([P1, P2])
    route = ScriptedRoute([Page((), "t2"), Page((), "t2"), Page((item("b"),))])
    await engine(snap, route, parallel=1).run()
    assert snap.state(P1) is UnitState.FAILED
    assert snap.state(P2) is UnitState.COMPLETE


async def test_expired_page_token_restarts_the_unit_once(snap: Snapshot) -> None:
    snap.add_units([P1])
    route = ScriptedRoute([Page((item("old"),), "t2"), RefreshError("x")])
    assert await engine(snap, route).run() is Outcome.SIGN_IN_EXPIRED
    route.script = [
        rpc(g.InvalidArgument),
        Page((item("a"),), "t2"),
        Page((item("b"),)),
    ]
    assert await engine(snap, route).run() is Outcome.FINISHED
    assert names(snap) == ["a", "b"]


async def test_sign_in_expired_pauses_without_losing_anything(snap: Snapshot) -> None:
    snap.add_units([P1, P2])
    route = ScriptedRoute([Page((item("a"),), "t2"), RefreshError("x")])
    assert await engine(snap, route, parallel=1).run() is Outcome.SIGN_IN_EXPIRED
    assert (snap.state(P1), snap.position(P1)) == (UnitState.RUNNING, "t2")
    assert snap.state(P2) is UnitState.PENDING


async def test_time_limit_stops_between_pages(snap: Snapshot) -> None:
    snap.add_units([P1])
    route = ScriptedRoute(
        [Page((item("a"),), "t2"), rpc(g.ResourceExhausted, retry_after=600), Page(())]
    )
    clock = FakeClock()
    assert await engine(snap, route, clock=clock, max_seconds=120).run() is Outcome.TIME_UP
    assert len(route.calls) == 2
    assert clock.now() < 1000 + 121
    assert snap.position(P1) == "t2"


async def test_stop_request_is_respected(snap: Snapshot) -> None:
    snap.add_units([P1, P2])
    route = ScriptedRoute([Page((), f"t{n}") for n in range(50)])
    running = engine(snap, route)
    original = route.fetch

    def fetch(unit: Unit, token: str, read_time: str) -> Page:
        if len(route.calls) == 5:
            running.stop()
        return original(unit, token, read_time)

    route.fetch = fetch  # type: ignore[method-assign]
    assert await running.run() is Outcome.STOPPED
    assert len(route.calls) < 10


async def test_a_bug_in_one_unit_does_not_stop_the_others(snap: Snapshot) -> None:
    snap.add_units([P1, P2])
    route = ScriptedRoute([ValueError("bug"), Page((item("b"),))])
    assert await engine(snap, route, parallel=1).run() is Outcome.FINISHED
    assert snap.state(P1) is UnitState.FAILED
    assert names(snap) == ["b"]


async def test_finished_units_can_reveal_more_work(snap: Snapshot) -> None:
    snap.add_units([P1])
    route = ScriptedRoute([Page((item("a"),)), Page((item("b"),))])
    await engine(snap, route, expand=lambda u: [P2] if u == P1 else []).run()
    assert names(snap) == ["a", "b"]


async def test_every_page_of_a_unit_uses_the_same_moment(snap: Snapshot) -> None:
    snap.add_units([P1])
    seen: list[str] = []
    route = ScriptedRoute([Page((), "t2"), Page((), "t3"), Page(())])
    original = route.fetch

    def fetch(unit: Unit, token: str, read_time: str) -> Page:
        seen.append(read_time)
        return original(unit, token, read_time)

    route.fetch = fetch  # type: ignore[method-assign]
    await engine(snap, route).run()
    assert len(set(seen)) == 1 and seen[0]
