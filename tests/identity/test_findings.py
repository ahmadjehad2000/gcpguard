from pathlib import Path

import pytest
from orgs import ORG, Org, sa

from gcpguard.identity.findings import find_identity_risks
from gcpguard.model import Result, Status
from gcpguard.store import Asset, Unit

NODE = "cloudresourcemanager.googleapis.com/Node"
ANN = "user:ann@x.test"
F, U, P = Status.FAIL, Status.UNKNOWN, Status.PASS


@pytest.fixture
def org(tmp_path: Path) -> Org:
    made = Org(tmp_path, {"folders/2": ORG, "projects/3": "folders/2", "projects/4": ORG})
    made.grant(ORG, "roles/viewer", ANN)
    unit = Unit(NODE, "ORGANIZATION", ORG)
    made.snap.add_units([unit])
    made.snap.save_page(unit, [Asset(ORG, NODE, "", (), {"displayName": "x.test"})], next_token="")
    return made


def results(org: Org, check: str) -> list[Result]:
    found = find_identity_risks(org.build(), ORG)
    return [r for r in found.results if r.check_id == f"identity.{check}"]


def states(org: Org, check: str) -> list[Status]:
    return [r.status for r in results(org, check)]


CHECKS = (
    "takeover_path",
    "external_member",
    "public_access",
    "basic_role_above_project",
    "whole_identity_pool",
    "cross_project_impersonation",
    "deleted_member",
)


@pytest.mark.parametrize("check", CHECKS)
def test_a_clean_organization_passes(org: Org, check: str) -> None:
    assert states(org, check) == [P]


@pytest.mark.parametrize("check", CHECKS)
def test_unread_grants_are_never_a_pass(org: Org, check: str) -> None:
    org.unreadable("*", "IAM_POLICY", "folders/2#self")
    found = results(org, check)
    assert [r.status for r in found] == [U]
    assert "folders/2" in found[0].gaps[0].missing


@pytest.mark.parametrize("check", CHECKS)
def test_seen_problems_stay_failures_when_other_data_is_missing(org: Org, check: str) -> None:
    pool = "iam.googleapis.com/projects/4/locations/global/workloadIdentityPools/ci"
    org.account("a", 3)
    org.grant(ORG, "roles/owner", "user:out@gmail.test", "allUsers", f"principalSet://{pool}/*")
    org.grant("projects/3", "roles/viewer", "deleted:user:old@x.test?uid=1")
    org.grant("projects/3", "roles/iam.serviceAccountTokenCreator", org.account("b", 4), ANN)
    org.grant("projects/3", "roles/owner", sa("a", 3))
    org.unreadable("*", "IAM_POLICY", "folders/2#self")
    found = states(org, check)
    assert F in found and U in found and P not in found


def test_the_path_tells_its_story(org: Org) -> None:
    org.account("a", 3)
    org.grant("projects/3", "roles/iam.serviceAccountTokenCreator", ANN)
    org.grant(ORG, "roles/resourcemanager.organizationAdmin", sa("a", 3))
    found = find_identity_risks(org.build(), ORG)
    result = next(r for r in found.results if r.check_id == "identity.takeover_path")
    assert result.status is F and result.severity == "critical"
    assert "ann@x.test" in result.detail and "organizations/1" in result.detail
    assert found.paths[0].origin == ANN


def test_a_conditional_path_is_unknown_and_says_why(org: Org) -> None:
    org.account("a", 3)
    org.grant("projects/3", "roles/iam.serviceAccountTokenCreator", ANN, condition="request.time")
    org.grant(ORG, "roles/resourcemanager.organizationAdmin", sa("a", 3))
    found = results(org, "takeover_path")
    assert [r.status for r in found] == [U]
    assert "condition" in found[0].gaps[0].missing


def test_an_unreadable_role_or_group_prevents_a_pass(org: Org) -> None:
    org.grant("projects/3", "projects/id-3/roles/secretive", ANN)
    assert states(org, "takeover_path") == [U]


def test_an_unreadable_group_prevents_a_pass_for_paths_only(org: Org) -> None:
    org.groups = {"g@x.test": None}
    org.grant("projects/3", "roles/viewer", "group:g@x.test")
    assert states(org, "takeover_path") == [U]
    assert states(org, "public_access") == [P]


def test_public_access_on_any_resource(org: Org) -> None:
    org.grant("//storage.googleapis.com/open", "roles/storage.objectViewer", "allUsers")
    found = results(org, "public_access")
    assert [(r.resource.name, r.status) for r in found] == [("//storage.googleapis.com/open", F)]


def test_external_members(org: Org) -> None:
    org.grant(
        "projects/3", "roles/viewer", "user:bob@other.test", "user:cat@x.test", "domain:x.test"
    )
    org.grant("projects/3", "roles/viewer", "serviceAccount:robot@far-away.iam.gserviceaccount.com")
    org.grant("projects/3", "roles/viewer", org.account("home", 4))
    found = results(org, "external_member")
    assert {r.part for r in found} == {
        "user:bob@other.test",
        "serviceAccount:robot@far-away.iam.gserviceaccount.com",
    }


def test_external_members_need_to_know_the_own_domain(tmp_path: Path) -> None:
    org = Org(tmp_path, {"projects/3": ORG})
    org.grant("projects/3", "roles/viewer", "user:bob@other.test")
    assert states(org, "external_member") == [U]


def test_more_own_domains(org: Org) -> None:
    org.grant("projects/3", "roles/viewer", "user:bob@other.test")
    found = find_identity_risks(org.build(), ORG, own_domains=("other.test",))
    assert [r.status for r in found.results if r.check_id == "identity.external_member"] == [P]


def test_admins_are_listed_with_how_they_got_there(org: Org) -> None:
    org.groups = {"g@x.test": [ANN]}
    org.grant("folders/2", "roles/owner", "group:g@x.test")
    admins = find_identity_risks(org.build(), ORG).admins
    assert [(a.member, a.node, a.role) for a in admins] == [
        ("group:g@x.test", "folders/2", "roles/owner")
    ]
    assert admins[0].people == (ANN,)


def test_cross_project_impersonation(org: Org) -> None:
    a = org.account("a", 3)
    org.grant("projects/4", "roles/iam.serviceAccountUser", a)
    org.account("b", 4)
    found = results(org, "cross_project_impersonation")
    assert [r.status for r in found] == [F]
    assert "projects/4" in found[0].detail
