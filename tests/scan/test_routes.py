from pathlib import Path
from typing import Any

import pytest
from errors_for_tests import http
from world import FakeClock, direct_call

from gcpguard.scan.direct import GAP_FIELDS
from gcpguard.scan.engine import Engine
from gcpguard.scan.google import GoogleCaller, WriteRefused
from gcpguard.scan.hierarchy import Hierarchy, hierarchy_units
from gcpguard.scan.routes import DIRECT, DirectRoute, InventoryRoute, all_routes
from gcpguard.scan.verify import verify_iam
from gcpguard.store import Snapshot, Unit, UnitState

FIREWALL = "compute.googleapis.com/Firewall"


class FakeGoogle:
    """Answers by (method, main argument). Anything unexpected is a test failure."""

    def __init__(self, answers: dict[tuple[str, str], Any]) -> None:
        self.answers = answers
        self.calls: list[tuple[str, str, dict[str, Any]]] = []

    def call(self, api: str, method: str, **params: Any) -> dict[str, Any]:
        main = str(
            params.get("parent")
            or params.get("resource")
            or params.get("project")
            or params.get("name")
            or params.get("projectId")
            or params.get("bucket")
            or ""
        )
        if method == "services.list" and (method, main) not in self.answers:
            raise http(403, "IAM_PERMISSION_DENIED")  # it is not known which services are on
        if method == "projects.get" and (method, main) not in self.answers:
            return {}  # then the number has to do
        self.calls.append((method, main, params))
        answer = self.answers[method, main]
        if isinstance(answer, list):
            answer = answer.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return dict(answer)


def test_the_caller_refuses_every_write_method() -> None:
    caller = GoogleCaller(credentials=None)
    for api, method in [
        ("compute.v1", "firewalls.delete"),
        ("cloudresourcemanager.v3", "projects.setIamPolicy"),
        ("serviceusage.v1", "services.enable"),
        ("iam.v1", "projects.serviceAccounts.keys.create"),
        ("iam.v1", "projects.serviceAccounts.signBlob"),
        ("compute.v1", "instances.insert"),
    ]:
        with pytest.raises(WriteRefused):
            caller.check(api, method)


def test_every_direct_route_exists_in_googles_description_and_only_reads() -> None:
    caller = GoogleCaller(credentials=None)
    for spec in DIRECT:
        caller.check(spec.api, spec.method)
        schema = caller.response_fields(spec.api, spec.method)
        assert spec.items in schema or spec.items == "", spec
        for gap in spec.gap_fields:
            assert gap in schema and gap in GAP_FIELDS, spec
        for field in schema:
            told = any(word in field.lower() for word in ("unreachable", "missing", "fail", "warn"))
            assert not told or field in GAP_FIELDS or not spec.items, f"{spec.method}: {field}"


def test_inventory_asks_for_one_type_at_one_moment() -> None:
    google = FakeGoogle(
        {
            ("assets.list", "organizations/1"): {
                "assets": [
                    {
                        "name": "//compute.googleapis.com/projects/p/global/firewalls/f",
                        "assetType": FIREWALL,
                        "ancestors": ["projects/7", "organizations/1"],
                        "resource": {"data": {"name": "f"}, "location": "global"},
                    }
                ],
                "nextPageToken": "t2",
            }
        }
    )
    page = InventoryRoute(google).fetch(
        Unit(FIREWALL, "RESOURCE", "organizations/1"), "t1", "2026-01-01T00:00:00+00:00"
    )
    params = google.calls[0][2]
    assert params["assetTypes"] == [FIREWALL]
    assert (params["pageToken"], params["readTime"]) == ("t1", "2026-01-01T00:00:00+00:00")
    assert params["pageSize"] == 1000
    asset = page.assets[0]
    assert (asset.project, asset.data["name"], page.next_token) == ("projects/7", "f", "t2")


def test_unreachable_zones_make_a_page_incomplete() -> None:
    spec = next(s for s in DIRECT if s.data_type == "compute.googleapis.com/Instance")
    google = FakeGoogle(
        {
            ("instances.aggregatedList", "7"): {
                "items": {
                    "zones/a": {
                        "instances": [
                            {
                                "name": "vm",
                                "selfLink": "https://www.googleapis.com/compute/v1/projects/p/zones/a/instances/vm",
                            }
                        ]
                    },
                    "zones/b": {"warning": {"code": "NO_RESULTS_ON_PAGE"}},
                },
                "unreachables": ["zones/c"],
            }
        }
    )
    page = DirectRoute(google, spec).fetch(Unit(spec.data_type, "RESOURCE", "projects/7"), "", "")
    assert [a.name for a in page.assets] == [
        "//compute.googleapis.com/projects/p/zones/a/instances/vm"
    ]
    assert "zones/c" in page.gap


ORG_TREE: dict[tuple[str, str], Any] = {
    ("folders.list", "organizations/1"): {"folders": [{"name": "folders/9", "displayName": "f"}]},
    ("projects.list", "organizations/1"): {
        "projects": [{"name": "projects/1", "projectId": "one", "state": "ACTIVE"}]
    },
    ("folders.list", "folders/9"): {},
    ("projects.list", "folders/9"): {
        "projects": [{"name": "projects/2", "projectId": "two", "state": "ACTIVE"}]
    },
}


async def walk(snap: Snapshot, google: FakeGoogle) -> Hierarchy:
    tree = Hierarchy(snap)
    snap.add_units(hierarchy_units("organizations/1"))
    await Engine(
        snap, all_routes(google), expand=tree.expand, clock=FakeClock(), call=direct_call
    ).run()
    return tree


@pytest.fixture
def snap(tmp_path: Path):
    with Snapshot.create(tmp_path / "s.sqlite", scope="organizations/1") as snapshot:
        yield snapshot


async def test_hierarchy_walks_every_folder(snap: Snapshot) -> None:
    google = FakeGoogle(dict(ORG_TREE))
    tree = await walk(snap, google)
    assert set(tree.projects()) == {"projects/1", "projects/2"}
    assert tree.ancestors("projects/2") == ("projects/2", "folders/9", "organizations/1")
    assert tree.project_id("projects/2") == "two"
    split = tree.split(Unit(FIREWALL, "RESOURCE", "organizations/1"))
    assert split is not None
    assert {u.scope for u in split.units} == {"projects/1", "folders/9"}
    assert split.hidden == ""


async def test_a_folder_that_cannot_be_listed_is_a_named_gap(snap: Snapshot) -> None:
    google = FakeGoogle(dict(ORG_TREE) | {("projects.list", "folders/9"): http(403)})
    tree = await walk(snap, google)
    split = tree.split(Unit(FIREWALL, "RESOURCE", "folders/9"))
    assert split is not None and "folders/9" in split.hidden


async def test_org_wide_settings_need_their_own_direct_read(snap: Snapshot) -> None:
    tree = await walk(snap, FakeGoogle(dict(ORG_TREE)))
    split = tree.split(Unit("*", "IAM_POLICY", "organizations/1"))
    assert split is not None
    assert "organizations/1#self" in {u.scope for u in split.units}


async def test_a_project_unknown_to_the_walk_is_reported(snap: Snapshot) -> None:
    tree = await walk(snap, FakeGoogle(dict(ORG_TREE)))
    assert tree.unlisted(["projects/1", "projects/99"]) == ("projects/99",)


async def test_a_deleted_project_fails_alone(snap: Snapshot) -> None:
    tree = await walk(snap, FakeGoogle(dict(ORG_TREE)))
    units = [Unit(FIREWALL, "RESOURCE", f"projects/{n}") for n in (1, 2)]
    snap.add_units(units)
    google = FakeGoogle(
        {("assets.list", "projects/1"): http(404), ("assets.list", "projects/2"): {}}
    )
    await Engine(
        snap, all_routes(google), split=tree.split, clock=FakeClock(), call=direct_call
    ).run()
    assert [snap.state(u) for u in units] == [UnitState.FAILED, UnitState.COMPLETE]


IAM = Unit("*", "IAM_POLICY", "organizations/1")


async def test_an_empty_iam_listing_is_an_error(snap: Snapshot) -> None:
    snap.add_units([IAM])
    google = FakeGoogle({("assets.list", "organizations/1"): {}})
    await Engine(snap, all_routes(google), clock=FakeClock(), call=direct_call).run()
    assert snap.state(IAM) is UnitState.FAILED
    assert "empty" in snap.evidence("*", "IAM_POLICY")[0].missing


async def test_deny_policies_are_read_one_by_one_because_lists_omit_rules() -> None:
    spec = next(s for s in DIRECT if s.data_type == "iam.googleapis.com/PolicyV2")
    parent = "policies/cloudresourcemanager.googleapis.com%2Fprojects%2F7/denypolicies"
    google = FakeGoogle(
        {
            ("policies.listPolicies", parent): {"policies": [{"name": f"{parent}/d"}]},
            ("policies.get", f"{parent}/d"): {
                "name": f"{parent}/d",
                "rules": [{"denyRule": {"deniedPrincipals": ["principalSet://goog/public:all"]}}],
            },
        }
    )
    page = DirectRoute(google, spec).fetch(Unit(spec.data_type, "RESOURCE", "projects/7"), "", "")
    assert page.assets[0].data["rules"]


def binding(*members: str) -> dict[str, Any]:
    return {"bindings": [{"role": "roles/owner", "members": list(members)}]}


@pytest.mark.parametrize(
    ("direct", "good"),
    [(binding("user:a@x"), True), (binding("user:a@x", "user:hidden@x"), False)],
)
async def test_random_nodes_are_compared_with_direct_reads(
    snap: Snapshot, direct: dict[str, Any], good: bool
) -> None:
    google = FakeGoogle(
        dict(ORG_TREE)
        | {
            ("assets.list", "organizations/1"): {
                "assets": [
                    {
                        "name": f"//cloudresourcemanager.googleapis.com/{node}",
                        "assetType": "x",
                        "ancestors": [node],
                        "iamPolicy": binding("user:a@x"),
                    }
                    for node in ("organizations/1", "folders/9", "projects/1", "projects/2")
                ]
            },
            ("organizations.getIamPolicy", "organizations/1"): binding("user:a@x"),
            ("folders.getIamPolicy", "folders/9"): binding("user:a@x"),
            ("projects.getIamPolicy", "projects/1"): http(403),
            ("projects.getIamPolicy", "projects/2"): direct,
        }
    )
    tree = await walk(snap, google)
    snap.add_units([IAM])
    await Engine(snap, all_routes(google), clock=FakeClock(), call=direct_call).run()
    report = verify_iam(snap, tree, google)
    assert (report.checked, report.refused) == (3, 1)
    assert snap.evidence("*", "IAM_POLICY")[0].complete is good
    assert report.wrong == (() if good else ("projects/2",))
