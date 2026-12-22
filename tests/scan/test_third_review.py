"""Mistakes that the third independent review found. Each one stays fixed."""

import sys
import threading
from pathlib import Path
from typing import Any

import pytest
from errors_for_tests import http
from test_auth import tool as _tool
from test_direct import REDIS, REDIS_LIST, P, on, read, scan_one
from test_routes import FakeGoogle
from world import FakeClock, direct_call

from gcpguard import app as controller
from gcpguard import gcloud
from gcpguard.app import Options
from gcpguard.checks.engine import Context, load_checks, run_check
from gcpguard.model import Status
from gcpguard.procs import find_program
from gcpguard.scan.auth import SignIn, Way
from gcpguard.scan.direct import DirectRoute
from gcpguard.scan.engine import Engine
from gcpguard.scan.google import GoogleCaller, HttpError
from gcpguard.scan.hierarchy import Hierarchy, hierarchy_units
from gcpguard.scan.routes import all_routes
from gcpguard.scan.table import DIRECT
from gcpguard.store import Snapshot, Unit, UnitState

DATASET = "bigquery.googleapis.com/Dataset"
KEY = "iam.googleapis.com/ServiceAccountKey"


gcloud_tool = _tool  # the fixture of the sign-in tests


# --- 1: a list that Google filters by the rights of the account


@pytest.mark.parametrize("held", [True, False])
async def test_an_empty_list_of_datasets_proves_nothing_without_the_right(
    tmp_path: Path, held: bool
) -> None:
    rights = {"permissions": ["bigquery.datasets.get"]} if held else {}
    google = FakeGoogle({("datasets.list", "7"): {}, ("projects.testIamPermissions", P): rights})
    snap, state = await scan_one(tmp_path, google, DATASET)
    with snap:
        [result] = run_check(load_checks()["bigquery.outside_sharing"], Context(snap))
    if held:
        assert (state, result.status) == (UnitState.COMPLETE, Status.NOT_APPLICABLE)
    else:
        assert (state, result.status) == (UnitState.PARTIAL, Status.UNKNOWN)
        assert "bigquery.datasets.get is missing" in result.gaps[0].missing


def test_no_other_complete_list_is_filtered_by_rights() -> None:
    caller = GoogleCaller(credentials=None)
    for spec in DIRECT:
        words = str(caller._method(spec.api, spec.method).get("description", ""))
        if "filtered to only include" in words and spec.complete:
            assert spec.sees_only, f"{spec.method}: {words}"


# --- 3: a parent that appears between a stop and the next start


def account(name: str) -> dict[str, str]:
    return {"name": f"projects/7/serviceAccounts/{name}"}


async def test_an_account_that_appears_during_a_pause_is_not_skipped(tmp_path: Path) -> None:
    def google(*names: str) -> FakeGoogle:
        keys = {
            ("projects.serviceAccounts.keys.list", account(n)["name"]): {
                "keys": [{"name": f"{account(n)['name']}/keys/1"}]
            }
            for n in names
        }
        return FakeGoogle(
            keys
            | {
                ("projects.serviceAccounts.list", P): {"accounts": [account(n) for n in names]},
                ("assets.list", P): http(403, "IAM_PERMISSION_DENIED"),
            }
        )

    unit = Unit(KEY, "RESOURCE", P)
    with Snapshot.create(tmp_path / "s.sqlite", scope=P) as snap:
        snap.add_units([unit])
        first = next(
            r for r in all_routes(google("b", "c")) if r.accepts(unit) and r.name != "inventory"
        )
        page = first.fetch(unit, "", "")
        snap.begin(unit, route=first.name)
        snap.save_page(unit, page.assets, next_token=page.next_token)
        routes = all_routes(google("a-new", "b", "c"))
        await Engine(snap, routes, clock=FakeClock(), call=direct_call).run()
        names = [a.name.split("/")[-3] for a in snap.unit_assets(unit)]
        assert (names, snap.state(unit)) == (["a-new", "b", "c"], UnitState.COMPLETE)


# --- 4: an entry that only stands for a place that did not answer


async def test_a_placeholder_is_a_gap_and_not_a_resource(tmp_path: Path) -> None:
    entry = {"name": f"{P}/locations/us-east1/instances/-", "state": "ERROR"}
    google = FakeGoogle(on("redis") | {REDIS_LIST: {"instances": [entry]}})
    snap, state = await scan_one(tmp_path, google, REDIS)
    with snap:
        results = run_check(load_checks()["redis.no_auth"], Context(snap))
    assert state is UnitState.PARTIAL
    assert [r.status for r in results] == [Status.UNKNOWN]
    assert "us-east1" in results[0].gaps[0].missing


# --- 5: a refusal belongs to one service


async def test_a_refusal_by_one_service_does_not_silence_another(tmp_path: Path) -> None:
    class Google(FakeGoogle):
        def call(self, api: str, method: str, **params: Any) -> dict[str, Any]:
            if api == "file.v1":
                raise http(403, "IAM_PERMISSION_DENIED")
            return super().call(api, method, **params)

    google = Google(
        on("redis", "file")
        | {REDIS_LIST: {}, ("assets.list", P): http(403, "IAM_PERMISSION_DENIED")}
    )
    units = [Unit("file.googleapis.com/Instance", "RESOURCE", P), Unit(REDIS, "RESOURCE", P)]
    with Snapshot.create(tmp_path / "s.sqlite", scope=P) as snap:
        snap.add_units(units)
        await Engine(snap, all_routes(google), clock=FakeClock(), call=direct_call).run()
        assert [snap.state(u) for u in units] == [UnitState.FAILED, UnitState.COMPLETE]


def test_every_route_of_a_type_has_a_name_of_its_own() -> None:
    names = [
        (r.name, r._spec.data_type)
        for r in all_routes(FakeGoogle({}))
        if isinstance(r, DirectRoute)
    ]
    assert len({n for n, _ in names}) == len(names)


# --- 6: several threads notice at once that the quota project may not be used


def test_every_parallel_call_survives_a_refused_quota_project(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    caller = GoogleCaller(None, "somebody-elses")
    together = threading.Barrier(4)

    class Request:
        def __init__(self) -> None:
            self.headers: dict[str, str] = {}

        def execute(self, num_retries: int) -> dict[str, Any]:
            if "x-goog-user-project" in self.headers:
                together.wait(5)
                error: HttpError = http(403, "USER_PROJECT_DENIED")
                error.content = b"USER_PROJECT_DENIED"
                raise error
            return {"ok": True}

    class Service:
        def projects(self) -> "Service":
            return self

        def get(self, **_: Any) -> Request:
            return Request()

    monkeypatch.setattr(caller, "_service", lambda api, place="": Service())
    answers: list[Any] = []

    def ask() -> None:
        try:
            answers.append(caller.call("cloudresourcemanager.v3", "projects.get", name=P))
        except HttpError as error:
            answers.append(error)

    threads = [threading.Thread(target=ask) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(10)
    assert answers == [{"ok": True}] * 4


# --- 7: whose identity is it really?


def connect(monkeypatch: pytest.MonkeyPatch, way: Way, account: str, who: str) -> SignIn:
    monkeypatch.setattr(controller, "sign_in", lambda *_, **__: SignIn(None, "p", account, way))
    monkeypatch.setattr(controller, "whoami", lambda _: who)
    return controller.connect(Options(scope=P, way=way, account=account))[1]


def test_the_report_names_the_person_in_the_token(monkeypatch: pytest.MonkeyPatch) -> None:
    assert connect(monkeypatch, Way.BROWSER, "ann@x.test", "bob@x.test").identity == "bob@x.test"
    assert connect(monkeypatch, Way.GCLOUD, "ann@x.test", "").identity == "ann@x.test"


def test_gcloud_answering_for_somebody_else_stops_the_scan(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(ValueError, match="answers for robot@p"):
        connect(monkeypatch, Way.GCLOUD, "ann@x.test", "robot@p.iam.gserviceaccount.com")


def test_a_token_from_outside_never_reaches_gcloud(
    gcloud_tool: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CLOUDSDK_AUTH_ACCESS_TOKEN", "of-somebody-else")
    monkeypatch.setenv("CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT", "robot@p")
    gcloud_tool.answers = {"auth print-access-token": "token"}
    gcloud.access_token("ann@x.test")
    assert not [k for k in gcloud_tool.env[-1] if k.upper().startswith("CLOUDSDK_AUTH_")]


# --- 14: a program that lies in the current folder


def test_a_program_in_the_current_folder_is_never_found(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    here, there = tmp_path / "here", tmp_path / "there"
    ending = ".cmd" if sys.platform == "win32" else ""
    for folder in (here, there):
        folder.mkdir()
        file = folder / f"gcpguard-example{ending}"
        file.write_text("exit 1", encoding="utf-8")
        file.chmod(0o755)
    monkeypatch.chdir(here)
    separator = ";" if sys.platform == "win32" else ":"
    monkeypatch.setenv("PATH", separator.join(["", ".", "here"]))
    assert find_program("gcpguard-example") == ""
    monkeypatch.setenv("PATH", separator.join([".", str(there)]))
    assert Path(find_program("gcpguard-example")).parent == there


# --- 16 and 17: honest, but more was lost than necessary


def test_an_old_page_position_starts_the_unit_again() -> None:
    parents = {("projects.serviceAccounts.list", P): {"accounts": [account("a")]}}
    keys = ("projects.serviceAccounts.keys.list", account("a")["name"])
    google = FakeGoogle(parents | {keys: [{"keys": [], "nextPageToken": "t"}, http(400)]})
    route = DirectRoute(google, next(s for s in DIRECT if s.data_type == KEY))
    unit = Unit(KEY, "RESOURCE", P)
    page = route.fetch(unit, "", "")
    with pytest.raises(HttpError):
        route.fetch(unit, page.next_token, "")


async def test_folders_are_not_asked_for_what_cannot_be_there(tmp_path: Path) -> None:
    org = "organizations/1"
    answers = {
        ("folders.list", org): {"folders": [{"name": "folders/2"}]}, ("projects.list", org): {},
        ("folders.list", "folders/2"): {}, ("projects.list", "folders/2"): {},
    }  # fmt: skip
    with Snapshot.create(tmp_path / "s.sqlite", scope=org) as snap:
        tree = Hierarchy(snap)
        snap.add_units(hierarchy_units(org))
        await Engine(snap, all_routes(FakeGoogle(answers)), expand=tree.expand,
                     clock=FakeClock(), call=direct_call).run()  # fmt: skip
        roles = tree.split(Unit("iam.googleapis.com/Role", "RESOURCE", "folders/2"))
        names = tree.split(Unit("*", "NAMES", org))
        grants = tree.split(Unit("*", "IAM_POLICY", "folders/2"))
    assert roles and not roles.units
    assert names and [u.scope for u in names.units] == ["folders/2"]
    assert grants and [u.scope for u in grants.units] == ["folders/2#self"]
    assert read  # used by the tests above through the same module


# --- a wall of a security policy counts for the whole scan


async def test_a_blocked_list_is_not_fetched_through_another_part_of_the_scan(
    tmp_path: Path,
) -> None:
    from gcpguard.scan.engine import WALLS
    from gcpguard.scan.session import scan

    blocked = http(403, "SECURITY_POLICY_VIOLATED")
    bucket = "storage.googleapis.com/Bucket"

    class Google(FakeGoogle):
        def call(self, api: str, method: str, **params: Any) -> dict[str, Any]:
            self.calls.append((method, str(params.get("assetTypes", "")), params))
            if method == "buckets.list":
                raise blocked
            if method == "projects.getIamPolicy":
                return {"bindings": [{"role": "roles/viewer", "members": ["user:a@x.test"]}]}
            if method == "projects.get":
                return {"name": P, "projectId": "shop", "parent": "organizations/1"}
            raise http(403, "IAM_PERMISSION_DENIED")

    google = Google({})
    with Snapshot.create(tmp_path / "s.sqlite", scope=P) as snap:
        await scan(snap, google, [bucket], clock=FakeClock(), call=direct_call)
        assert snap.state(Unit(bucket, "RESOURCE", P)) is UnitState.BLOCKED
        assert bucket in snap.get_meta(WALLS)
        first = next(i for i, c in enumerate(google.calls) if c[0] == "buckets.list")
        later = [c for c in google.calls[first + 1 :] if c[0] == "buckets.list" or bucket in c[1]]
    assert not later
