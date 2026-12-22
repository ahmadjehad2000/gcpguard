"""Mistakes that an independent review found in the scanner. Each one stays fixed."""

import contextlib
import json
import random
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from errors_for_tests import http
from fakecloud import FIREWALL, FakeCloud
from test_failures import FragileSnapshot, Killed
from test_routes import FakeGoogle
from world import FakeClock, ScriptedRoute, direct_call, item

from gcpguard.identity.policy import Identity, Verdict
from gcpguard.redact import redact
from gcpguard.scan.engine import Engine
from gcpguard.scan.errors import classify
from gcpguard.scan.hierarchy import Hierarchy
from gcpguard.scan.routes import DIRECT, DirectRoute
from gcpguard.scan.session import scan
from gcpguard.scan.units import Page
from gcpguard.store import Asset, Snapshot, Unit, UnitState

ANN = "user:ann@x.test"
SET = "resourcemanager.projects.setIamPolicy"


def cloud() -> FakeCloud:
    made = FakeCloud(
        {"organizations/1": "", "folders/2": "organizations/1", "projects/3": "folders/2"}
    )
    made.policies = {
        "organizations/1": {"bindings": [{"role": "roles/owner", "members": ["group:g@x.test"]}]},
        "folders/2": {"bindings": [{"role": "roles/viewer", "members": ["user:bob@x.test"]}]},
        "projects/3": {"bindings": [{"role": "roles/viewer", "members": ["user:bob@x.test"]}]},
    }
    made.groups = {
        "g@x.test": [{"name": "m", "type": "USER", "preferredMemberKey": {"id": "ann@x.test"}}]
    }
    made.roles = [
        {"name": "roles/owner", "includedPermissions": [SET]},
        {"name": "roles/viewer", "includedPermissions": []},
    ]
    return made


async def run(snap: Snapshot, google: Any) -> Any:
    return await scan(
        snap, google, (FIREWALL,), clock=FakeClock(), call=direct_call, rng=random.Random(1)
    )


class DiesAfter(FragileSnapshot):
    """Dies right after a chosen unit was saved as finished."""

    target: Callable[[Unit], bool] = staticmethod(lambda unit: False)
    done = False
    rng = random.Random(1)

    def save_page(self, unit: Unit, *args: Any, **kwargs: Any) -> None:
        super().save_page(unit, *args, **kwargs)
        if type(self).target(unit) and not type(self).done and not kwargs.get("next_token"):
            type(self).done = True
            raise Killed


@pytest.mark.parametrize("scope", ["organizations/1", "projects/3"])
@pytest.mark.parametrize("content", ["IAM_POLICY", "ANCESTRY", "HIERARCHY"])
async def test_a_kill_never_loses_work_that_a_finished_unit_revealed(
    tmp_path: Path, scope: str, content: str
) -> None:
    path = tmp_path / "s.sqlite"
    FragileSnapshot.risk = 0.0
    DiesAfter.done = False
    DiesAfter.target = staticmethod(lambda unit: unit.content == content)
    snap = DiesAfter.create(path, scope=scope)
    with contextlib.suppress(Killed):
        await run(snap, cloud())
    snap.close()
    with Snapshot.open(path) as again:
        end = await run(again, cloud())
        answer = Identity(again).access(ANN, SET, "projects/3")
        assert end.complete and answer.verdict is Verdict.ALLOWED, answer


async def test_a_kill_cannot_turn_partial_into_complete(tmp_path: Path) -> None:
    unit = Unit(FIREWALL, "RESOURCE", "projects/3")
    DiesAfter.done = False
    DiesAfter.target = staticmethod(lambda u: u == unit)
    FragileSnapshot.risk = 0.0
    with DiesAfter.create(tmp_path / "s.sqlite", scope="projects/3") as snap:
        snap.add_units([unit])
        route = ScriptedRoute([Page((item("a"),))], weaker="sees less")
        with pytest.raises(Killed):
            await Engine(snap, [route], clock=FakeClock(), call=direct_call).run()
        assert snap.state(unit) is UnitState.PARTIAL


def test_only_listings_can_be_split(tmp_path: Path) -> None:
    with Snapshot.create(tmp_path / "s.sqlite", scope="folders/2") as snap:
        tree = Hierarchy(snap)
        for content in ("ANCESTRY", "ORGANIZATION", "MEMBERS", "PREDEFINED", "HIERARCHY"):
            assert tree.split(Unit("x", content, "folders/2")) is None
        assert tree.split(Unit("x", "RESOURCE", "folders/2")) is not None


async def test_a_refused_parent_stays_a_gap_in_a_folder_scan(tmp_path: Path) -> None:
    google = cloud()

    def before(method: str, kind: str, scope: str, token: str) -> None:
        if method == "folders.get":
            raise http(403)

    google.before = before
    with Snapshot.create(tmp_path / "s.sqlite", scope="folders/2") as snap:
        end = await run(snap, google)
        assert not end.complete
        assert Identity(snap).access(ANN, SET, "projects/3").verdict is Verdict.UNKNOWN


async def test_a_project_scan_knows_its_own_id(tmp_path: Path) -> None:
    with Snapshot.create(tmp_path / "s.sqlite", scope="projects/3") as snap:
        await run(snap, cloud())
        assert Hierarchy(snap).projects() == {"projects/3": "id-3"}


async def test_a_blocked_listing_is_not_verified_by_another_route(tmp_path: Path) -> None:
    google = cloud()

    def before(method: str, kind: str, scope: str, token: str) -> None:
        if kind == "IAM" and method == "assets.list":
            raise http(403, "SECURITY_POLICY_VIOLATED")

    google.before = before
    with Snapshot.create(tmp_path / "s.sqlite", scope="organizations/1") as snap:
        await run(snap, google)
    assert not [c for c in google.calls if c[0].endswith("getIamPolicy")]


def sql_users() -> Any:
    return next(s for s in DIRECT if s.data_type == "sqladmin.googleapis.com/User")


def test_a_region_that_does_not_answer_is_a_gap_in_nested_reads() -> None:
    google = FakeGoogle(
        {
            ("instances.list", "3"): {
                "items": [{"name": "db"}],
                "warnings": [{"code": "REGION_UNREACHABLE", "region": "europe-west9"}],
            },
            ("users.list", "3"): {"items": [{"name": "root", "project": "p", "instance": "db"}]},
        }
    )
    unit = Unit("sqladmin.googleapis.com/User", "RESOURCE", "projects/3")
    page = DirectRoute(google, sql_users()).fetch(unit, "", "")
    assert len(page.assets) == 1 and "europe-west9" in page.gap


def test_a_parent_listing_that_never_ends_is_stopped() -> None:
    google = FakeGoogle({("instances.list", "3"): {"items": [], "nextPageToken": "same"}})
    unit = Unit("sqladmin.googleapis.com/User", "RESOURCE", "projects/3")
    with pytest.raises(RuntimeError, match="repeated"):
        DirectRoute(google, sql_users()).fetch(unit, "", "")
    assert len(google.calls) == 2


@pytest.mark.parametrize(
    ("data", "path"),
    [
        (
            {"pushConfig": {"pushEndpoint": "https://a.test/p?token=hunter2&x=1"}},
            "pushConfig.pushEndpoint",
        ),
        ({"args": ["--db-password=hunter2", "--port=80"]}, "args[0]"),
        ({"args": ["-H", "Authorization: Bearer hunter2"]}, "args[1]"),
        (
            {"httpHeaders": [{"name": "Authorization", "value": "Bearer hunter2"}]},
            "httpHeaders[Authorization]",
        ),
        ({"env": ["hunter2"]}, None),
        ({"script": "curl -H 'Authorization: Bearer hunter2hunter2' https://a.test"}, "script"),
    ],
)
def test_secrets_in_unusual_places_are_removed(data: dict[str, Any], path: str | None) -> None:
    done = redact(data)
    assert "hunter2" not in json.dumps(done.data) + repr(done.hits)
    assert [hit.path for hit in done.hits] == ([path] if path else [])


def test_two_kinds_of_asset_with_one_name_are_both_kept(tmp_path: Path) -> None:
    unit = Unit("*", "NAMES", "projects/3")
    with Snapshot.create(tmp_path / "s.sqlite", scope="projects/3") as snap:
        snap.add_units([unit])
        snap.save_page(
            unit,
            [Asset("//x/a", "a/A", "", (), {}), Asset("//x/a", "b/B", "", (), {})],
            next_token="",
        )
        assert len(snap.unit_assets(unit)) == 2


@pytest.mark.parametrize("value", ["inf", "nan", "1e99"])
def test_an_absurd_wait_is_not_obeyed(value: str) -> None:
    wait = classify(http(429, headers={"retry-after": value})).retry_after
    assert wait is None or wait <= 3600


def test_the_folder_of_a_snapshot_is_private(tmp_path: Path) -> None:
    import os
    import stat
    import subprocess

    folder = tmp_path / "scans" / "one"
    with Snapshot.create(folder / "scan.sqlite", scope="projects/3") as snap:
        snap.add_units([Unit("a", "b", "c")])
        for file in folder.iterdir():
            if os.name == "nt":
                listing = subprocess.run(
                    [r"C:\Windows\System32\icacls.exe", str(file)],
                    capture_output=True,
                    encoding="utf-8",
                    errors="replace",
                ).stdout
                assert len([x for x in listing.splitlines() if ":(" in x]) == 1, listing
            else:
                assert stat.S_IMODE(file.stat().st_mode) == 0o600
