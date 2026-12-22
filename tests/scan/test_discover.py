"""An organization scan by somebody who has no rights on the organization."""

from pathlib import Path
from typing import Any

import pytest
from errors_for_tests import http
from test_direct import on
from test_live_lessons import policy
from test_routes import FakeGoogle
from world import FakeClock, direct_call

from gcpguard.checks.engine import Context
from gcpguard.checks.functions.governance import policy_state
from gcpguard.scan.discover import Visible
from gcpguard.scan.google import GoogleCaller
from gcpguard.scan.hierarchy import HIERARCHY, Hierarchy
from gcpguard.scan.routes import ProjectIamRoute
from gcpguard.scan.session import scan
from gcpguard.scan.table import GRANTS
from gcpguard.store import Snapshot, Unit, UnitState

ORG = "organizations/1"
DENIED = http(403, "IAM_PERMISSION_DENIED")


def node(kind: str, number: int) -> dict[str, Any]:
    return {"resourceId": {"type": kind, "id": str(number)}}


def visible() -> dict[tuple[str, str], Any]:
    """organizations/1 > folders/9 (hidden) > folders/8 > projects/3, and projects/4 at the top."""
    return {
        ("organizations.search", ""): {"organizations": [{"name": ORG, "displayName": "x.test"}]},
        ("folders.search", ""): {
            "folders": [{"name": "folders/8", "displayName": "shop", "parent": "folders/9"}]
        },
        ("projects.search", ""): [
            {
                "projects": [
                    {"name": "projects/3", "projectId": "three", "parent": "folders/8"},
                    {"name": "projects/6", "projectId": "gone", "state": "DELETE_REQUESTED"},
                ],
                "nextPageToken": "b",
            },
            {
                "projects": [
                    {"name": "projects/4", "projectId": "four", "parent": ORG},
                    {"name": "projects/5", "projectId": "other", "parent": "organizations/2"},
                ]
            },
        ],
        ("projects.getAncestry", "three"): {
            "ancestor": [
                node("project", 3),
                node("folder", 8),
                node("folder", 9),
                node("organization", 1),
            ]
        },
    }


def test_the_chooser_shows_everything_with_a_name() -> None:
    places = Visible(FakeGoogle(visible())).places()
    assert [(p.name, p.title) for p in places] == [
        (ORG, "x.test"), ("folders/8", "shop"), ("projects/3", "three"), ("projects/4", "four"),
        ("projects/5", "other"),
    ]  # fmt: skip


def test_a_refused_kind_does_not_hide_the_others() -> None:
    answers = visible() | {("organizations.search", ""): DENIED, ("folders.search", ""): DENIED}
    assert len(Visible(FakeGoogle(answers)).places()) == 3


async def scan_org(tmp_path: Path, more: dict[tuple[str, str], Any] | None = None) -> Snapshot:
    answers = visible() | (more or {})

    class Refusing(FakeGoogle):
        def call(self, api: str, method: str, **params: Any) -> dict[str, Any]:
            try:
                return super().call(api, method, **params)
            except KeyError:
                raise DENIED from None

    snap = Snapshot.create(tmp_path / "s.sqlite", scope=ORG)
    kinds = ["orgpolicy.googleapis.com/Policy"]
    await scan(snap, Refusing(answers), kinds, clock=FakeClock(), call=direct_call)
    return snap


async def test_projects_are_found_and_the_hidden_folder_is_in_the_tree(tmp_path: Path) -> None:
    with await scan_org(tmp_path) as snap:
        tree = Hierarchy(snap)
        assert tree.projects() == {"projects/3": "three", "projects/4": "four"}
        assert tree.ancestors("projects/3") == ("projects/3", "folders/8", "folders/9", ORG)
        states = {snap.state(u) for u in snap.units() if u.content == HIERARCHY}
        assert states == {UnitState.PARTIAL}, "a search never proves that this is all"
        assert snap.state(Unit("*", "IAM_POLICY", "folders/9#self")) is UnitState.FAILED


async def test_a_setting_on_a_hidden_folder_keeps_the_answer_open(tmp_path: Path) -> None:
    """The organization enforces, but the hidden folder could have switched it off again."""
    rule = {"name": f"{ORG}/policies/iam.x", "spec": {"rules": [{"enforce": True}]}}
    listing = {("organizations.policies.list", ORG): {"policies": [rule]}}
    with await scan_org(tmp_path, listing) as snap:
        context = Context(snap)
        high = policy_state(context, "projects/4", ["iam.x"])
        low = policy_state(context, "projects/3", ["iam.x"])
    assert not all(e.complete for e in low.evidence)
    assert any("folders/9" in e.missing for e in low.evidence if not e.complete)
    assert high.enforced


# --- grants on single resources


@pytest.mark.parametrize("grants", GRANTS, ids=lambda g: g.words)
def test_every_policy_is_asked_for_as_google_describes_it(grants: Any) -> None:
    caller = GoogleCaller(credentials=None)
    caller.check(grants.listing.api, grants.method)
    known = {
        n.replace(".", "_") for n in caller._method(grants.listing.api, grants.method)["parameters"]
    }
    assert {grants.resource, grants.version} <= known


def test_public_secrets_and_services_are_found_without_asset_inventory() -> None:
    secret, service = "projects/7/secrets/s", "projects/7/locations/eu/services/web"
    google = FakeGoogle(
        on("secretmanager", "run")
        | {
            ("projects.getIamPolicy", "projects/7"): policy("user:ann@x"),
            ("projects.serviceAccounts.list", "projects/7"): {},
            ("buckets.list", "7"): {},
            ("projects.secrets.list", "projects/7"): {"secrets": [{"name": secret}]},
            ("projects.secrets.getIamPolicy", secret): policy("allUsers"),
            ("projects.locations.list", "projects/7"): {"locations": [{"locationId": "eu"}]},
            ("projects.locations.services.list", "projects/7/locations/eu"): {
                "services": [{"name": service}], "unreachable": ["us"],
            },
            ("projects.locations.services.getIamPolicy", service): policy("allUsers"),
        }
    )  # fmt: skip
    route, token, found, gaps = ProjectIamRoute(google), "", {}, set()
    unit = Unit("*", "IAM_POLICY", "projects/7")
    for _ in range(9):
        page = route.fetch(unit, token, "")
        found |= {a.name: a.asset_type for a in page.assets}
        gaps.add(page.gap)
        token = page.next_token
        if not token:
            break
    assert (
        found[f"//secretmanager.googleapis.com/{secret}"] == "secretmanager.googleapis.com/Secret"
    )
    assert found[f"//run.googleapis.com/{service}"] == "run.googleapis.com/Service"
    assert any("Cloud Run services: did not answer: us" in g for g in gaps)
    assert "repositories" in route.weakness(unit)
