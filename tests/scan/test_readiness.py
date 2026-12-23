"""What can be read is known before the scan starts."""

from typing import Any

import pytest
from errors_for_tests import http
from test_discover import DENIED, ORG, visible
from test_routes import FakeGoogle

from gcpguard.checks.engine import load_checks, types_to_read
from gcpguard.scan.google import GoogleCaller
from gcpguard.scan.readiness import INVENTORY, _for_parents, readiness
from gcpguard.scan.table import DIRECT, GRANTS

TYPES = types_to_read(load_checks().values())
ALL = {p for s in DIRECT for p in (*s.permission.split(), *_for_parents(s))} | {
    g.listing.permission for g in GRANTS
}


class Rights(FakeGoogle):
    """Knows which permissions the account has on which node."""

    def __init__(self, held: dict[str, set[str]], answers: dict[tuple[str, str], Any]) -> None:
        super().__init__(answers)
        self.held = held

    def call(self, api: str, method: str, **params: Any) -> dict[str, Any]:
        if method.endswith(".testIamPermissions"):
            asked = params["body"]["permissions"]
            assert len(asked) <= 100
            return {"permissions": [p for p in asked if p in self.held.get(params["resource"], ())]}
        return super().call(api, method, **params)


def services(project: str, *names: str) -> dict[tuple[str, str], Any]:
    found = [{"name": f"{project}/services/{n}.googleapis.com"} for n in names]
    return {("services.list", project): {"services": found}}


def test_asset_inventory_needs_nothing_else() -> None:
    held = {"projects/3": {*INVENTORY}}
    found = readiness(Rights(held, {("assets.list", "projects/3"): {}}), "projects/3", TYPES)
    assert found.inventory and not found.refused and "Everything" in found.sentence
    off = {("assets.list", "projects/3"): http(403, "SERVICE_DISABLED")}
    assert not readiness(Rights(held, off), "projects/3", TYPES).inventory


def test_a_project_without_inventory_is_counted_kind_by_kind() -> None:
    google = Rights(
        {"projects/3": ALL - {"redis.instances.list"}}, services("projects/3", "redis", "compute")
    )
    found = readiness(google, "projects/3", TYPES)
    kinds = {k.data_type: k for k in found.kinds}
    assert kinds["compute.googleapis.com/Firewall"].ready
    assert kinds["alloydb.googleapis.com/Cluster"].off
    assert [k.data_type for k in found.refused] == ["redis.googleapis.com/Instance"]
    assert found.roles == ("roles/iam.securityReviewer",)
    assert "1 is refused" in found.sentence and "switched off" in found.sentence


def test_an_organization_is_judged_by_some_of_its_projects() -> None:
    answers = visible() | services("projects/3", "redis") | services("projects/4", "redis")
    held = {"projects/3": ALL, "projects/4": ALL - {"redis.instances.list"}}
    found = readiness(Rights(held, answers), ORG, TYPES)
    assert found.looked_at == ("projects/3", "projects/4")
    refused = {k.data_type for k in found.refused}
    assert "redis.googleapis.com/Instance" in refused, "one refusal makes the answer incomplete"
    assert "orgpolicy.googleapis.com/Policy" in refused, "nothing may be read on the top itself"


def test_a_refused_question_is_a_sentence_and_not_a_crash() -> None:
    class Closed(FakeGoogle):
        def call(self, *_: Any, **__: Any) -> dict[str, Any]:
            raise DENIED

    assert "could not be asked" in readiness(Closed({}), "projects/3", TYPES).sentence
    empty = visible() | {("projects.search", ""): {}, ("folders.search", ""): {}}
    assert "sees no project" in readiness(Rights({}, empty), ORG, TYPES).sentence


@pytest.mark.parametrize("kind", ["projects", "folders", "organizations"])
def test_asking_for_permissions_is_a_read(kind: str) -> None:
    GoogleCaller(credentials=None).check("cloudresourcemanager.v3", f"{kind}.testIamPermissions")
    assert http(403)


def test_a_missing_right_to_list_the_places_is_a_refusal_too() -> None:
    google = Rights(
        {"projects/3": ALL - {"cloudkms.keyRings.list"}}, services("projects/3", "cloudkms")
    )
    refused = {k.data_type: k.missing for k in readiness(google, "projects/3", TYPES).refused}
    assert refused == {"cloudkms.googleapis.com/CryptoKey": ("cloudkms.keyRings.list",)}


def _below_an_organization() -> dict[tuple[str, str], Any]:
    return services("projects/3", "redis", "logging") | {
        ("projects.get", "projects/3"): {"name": "projects/3", "parent": "folders/5"},
        ("folders.get", "folders/5"): {"name": "folders/5", "parent": ORG, "displayName": "Shops"},
        ("organizations.get", ORG): {"name": ORG, "displayName": "example.test"},
    }


def test_refusals_above_a_project_are_known_before_the_scan() -> None:
    google = Rights({"projects/3": ALL, "folders/5": ALL}, _below_an_organization())
    found = readiness(google, "projects/3", TYPES, "shop")
    assert not found.refused
    folder, top = found.above
    assert (folder.title, folder.refused) == ("Shops", ())
    assert (top.node, top.title) == (ORG, "example.test")
    assert {k.data_type for k in top.refused} == {
        "*", "orgpolicy.googleapis.com/Policy", "iam.googleapis.com/PolicyV2",
        "iam.googleapis.com/PolicyBinding", "logging.googleapis.com/LogSink",
    }  # fmt: skip
    assert "roles/iam.denyReviewer" in top.roles and "roles/iam.securityReviewer" in top.roles


def test_services_that_are_off_where_it_is_paid_are_named() -> None:
    answers = _below_an_organization() | services("projects/shop", "logging", "iam")
    found = readiness(Rights({"projects/3": ALL}, answers), "projects/3", TYPES, "shop")
    assert "orgpolicy.googleapis.com" in found.switch_on
    assert "logging.googleapis.com" not in found.switch_on


def test_asset_inventory_on_the_organization_needs_nothing_else_there() -> None:
    held = {"projects/3": ALL, "folders/5": {*INVENTORY}, ORG: {*INVENTORY}}
    found = readiness(Rights(held, _below_an_organization()), "projects/3", TYPES)
    assert found.refused_above == 0
