"""Mistakes that an independent review found in the identity engine. Each one stays fixed."""

from collections.abc import Iterator
from pathlib import Path

import pytest
from orgs import DENY, ORG, Org, sa
from test_findings import results, states
from test_paths import ANN, TOKEN, find, on

from gcpguard.identity.findings import find_identity_risks
from gcpguard.identity.paths import takeover_paths
from gcpguard.identity.policy import Verdict, is_service_agent
from gcpguard.model import Status
from gcpguard.store import Asset

F, U, P = Status.FAIL, Status.UNKNOWN, Status.PASS
TOP = "roles/resourcemanager.organizationAdmin"
SET = "resourcemanager.projects.setIamPolicy"
FOLDER = "cloudresourcemanager.googleapis.com/Folder"
PROJECT = "cloudresourcemanager.googleapis.com/Project"


@pytest.fixture
def org(tmp_path: Path) -> Iterator[Org]:
    made = Org(tmp_path, {"folders/2": ORG, "projects/3": "folders/2", "projects/4": ORG})
    yield made
    made.snap.close()


# --- no false PASS and no false "denied"


@pytest.mark.parametrize("kind", [FOLDER, PROJECT])
def test_an_unlisted_part_of_the_hierarchy_is_unknown(org: Org, kind: str) -> None:
    org.grant(ORG, "roles/viewer", ANN)
    org.unreadable(kind, "HIERARCHY", "folders/2#x")
    assert states(org, "takeover_path") == [U]


def test_missing_ancestors_are_unknown_in_access_too(org: Org) -> None:
    org.grant(ORG, "roles/viewer", ANN)
    org.unreadable("cloudresourcemanager.googleapis.com/Node", "ANCESTRY", "projects/3")
    assert org.build().access(ANN, SET, "projects/3").verdict is Verdict.UNKNOWN


def test_a_group_that_was_never_read_is_unknown(org: Org) -> None:
    org.grant("projects/3", "roles/owner", "group:lost@x.test")
    found = org.build()
    assert found.access(ANN, SET, "projects/3").verdict is Verdict.UNKNOWN


@pytest.mark.parametrize(
    "raw", [{"type": "USER"}, {"type": "OTHER", "preferredMemberKey": {"id": "C01"}}]
)
def test_a_group_with_strange_members_is_not_fully_known(org: Org, raw: dict[str, object]) -> None:
    from gcpguard.store import Unit

    org.grant("projects/3", "roles/owner", "group:g@x.test")
    unit = Unit("cloudidentity.googleapis.com/Group", "MEMBERS", "group:g@x.test")
    org.snap.add_units([unit])
    org.snap.save_page(unit, [Asset("m", unit.data_type, "", (), dict(raw))], next_token="")
    assert org.build().access(ANN, SET, "projects/3").verdict is Verdict.UNKNOWN


def test_access_to_a_resource_uses_its_ancestors(org: Org) -> None:
    org.grant("projects/3", "roles/owner", ANN)
    bucket = "//storage.googleapis.com/b3"
    org.grant(bucket, "roles/viewer", "user:bob@x.test")
    org.ancestors[bucket] = ("projects/3", "folders/2", ORG)
    found = org.build()
    assert found.access(ANN, SET, bucket).verdict is Verdict.ALLOWED
    assert found.access(ANN, SET, "//storage.googleapis.com/lost").verdict is Verdict.UNKNOWN


def test_permissions_that_are_not_stored_are_unknown(org: Org) -> None:
    org.grant("projects/3", "roles/viewer", ANN)
    found = org.build().access(ANN, "storage.objects.get", "projects/3")
    assert found.verdict is Verdict.UNKNOWN


def test_whether_a_workload_has_an_attribute_cannot_be_known(org: Org) -> None:
    pool = "iam.googleapis.com/projects/4/locations/global/workloadIdentityPools/ci"
    org.grant("projects/3", "roles/owner", f"principalSet://{pool}/attribute.repo/a")
    found = org.build().access(f"principal://{pool}/subject/s", SET, "projects/3")
    assert found.verdict is Verdict.UNKNOWN


def test_cross_project_needs_roles_and_accounts(org: Org) -> None:
    org.grant("projects/4", "organizations/9/roles/x", org.account("a", 3))
    assert states(org, "cross_project_impersonation") == [U]


def test_accounts_from_outside_the_scan_are_a_gap_not_a_pass(tmp_path: Path) -> None:
    org = Org(tmp_path, {}, scope="projects/3")
    org.grant("projects/3", "roles/owner", "serviceAccount:a@id-4.iam.gserviceaccount.com")
    found = find_identity_risks(org.build(), "projects/3", own_domains=("x.test",))
    by_check = {r.check_id.split(".")[1]: r.status for r in found.results}
    assert by_check["takeover_path"] is U
    assert by_check["external_member"] is U
    org.snap.close()


# --- no hidden paths


@pytest.mark.parametrize("role", ["roles/resourcemanager.projectIamAdmin", "custom"])
def test_changing_a_project_policy_reaches_its_accounts(org: Org, role: str) -> None:
    if role == "custom":
        role = "organizations/1/roles/helper"
        org.custom[role] = [SET]
    org.grant("projects/3", role, ANN)
    org.grant(ORG, TOP, org.account("a", 3))
    found = find(org)
    assert found is not None and found.sure
    assert (found.target, len(found.steps)) == (ORG, 1)


def test_an_editable_role_reaches_the_accounts_below(org: Org) -> None:
    org.custom["projects/id-3/roles/mine"] = ["storage.objects.get"]
    org.grant("projects/3", "projects/id-3/roles/mine", ANN)
    org.grant("projects/3", "roles/iam.roleAdmin", ANN)
    org.grant(ORG, TOP, org.account("a", 3))
    found = find(org)
    assert found is not None and found.target == ORG


def test_owning_all_projects_is_not_owning_the_organization(org: Org) -> None:
    org.grant(ORG, "roles/resourcemanager.projectIamAdmin", ANN)
    org.grant(ORG, TOP, org.account("a", 4))
    found = find(org)
    assert found is not None and found.target == ORG and found.reach == "organizations"


def test_an_uncertain_deny_keeps_the_act_as_path_as_unknown(org: Org) -> None:
    org.custom["organizations/1/roles/c"] = ["compute.instances.create"]
    org.grant("projects/3", "roles/iam.serviceAccountUser", ANN)
    org.grant("projects/3", "organizations/1/roles/c", ANN)
    org.grant(ORG, TOP, org.account("a", 3))
    org.forbid(
        ORG,
        ["compute.googleapis.com/instances.create"],
        ["principalSet://goog/cloudIdentityCustomerId/C1"],
    )
    found = find(org)
    assert found is not None and not found.sure


@pytest.mark.parametrize(
    ("email", "agent"),
    [
        ("service-12345@evil-proj.iam.gserviceaccount.com", False),
        ("service-3@compute-system.iam.gserviceaccount.com", True),
        ("service-3@gcp-sa-pubsub.iam.gserviceaccount.com", True),
        ("robot@compute-system.iam.gserviceaccount.com", False),
        ("3@cloudservices.gserviceaccount.com", True),
        ("app@p.iam.gserviceaccount.com", False),
    ],
)
def test_only_googles_own_agents_are_agents(email: str, agent: bool) -> None:
    assert is_service_agent(f"serviceAccount:{email}") is agent


def test_the_old_cloud_build_account_can_be_used_by_starting_a_build(org: Org) -> None:
    org.custom["organizations/1/roles/b"] = ["cloudbuild.builds.create"]
    org.grant("projects/3", "organizations/1/roles/b", ANN)
    org.grant(ORG, TOP, "serviceAccount:3@cloudbuild.gserviceaccount.com")
    found = find(org)
    assert found is not None and found.target == ORG


def test_a_certain_path_is_never_covered_by_an_uncertain_one(org: Org) -> None:
    org.groups = {"g@x.test": [ANN]}
    org.account("a", 3)
    org.grant("projects/3", TOKEN, "group:g@x.test", condition="x")
    org.grant(ORG, TOP, sa("a", 3))
    org.custom["projects/id-4/roles/helper"] = [SET]
    org.grant("projects/4", "projects/id-4/roles/helper", ANN)
    mine = [p for p in takeover_paths(org.build()) if p.origin == ANN]
    assert [(p.target, p.sure) for p in mine if p.sure] == [("projects/4", True)]


def test_a_more_dangerous_uncertain_path_is_shown_as_well(org: Org) -> None:
    org.account("a", 3)
    org.grant("projects/3", TOKEN, ANN, condition="x")
    org.grant(ORG, TOP, sa("a", 3))
    org.custom["projects/id-4/roles/helper"] = [SET]
    org.grant("projects/4", "projects/id-4/roles/helper", ANN)
    mine = {(p.target, p.sure) for p in takeover_paths(org.build()) if p.origin == ANN}
    assert mine == {("projects/4", True), (ORG, False)}


# --- no invented paths


def two_steps(org: Org) -> None:
    org.account("a", 3)
    org.grant(ORG, TOP, sa("a", 3))


@pytest.mark.parametrize(
    ("denied", "exceptions"),
    [
        (["iam.googleapis.com/serviceAccounts.*"], []),
        (["iam.googleapis.com/*.*"], []),
        (["iam.googleapis.com/*.getAccessToken"], []),
    ],
)
def test_every_form_of_deny_pattern(org: Org, denied: list[str], exceptions: list[str]) -> None:
    two_steps(org)
    org.grant("projects/3", "roles/iam.workloadIdentityUser", ANN)
    org.forbid(ORG, denied, ["principalSet://goog/public:all"], exceptionPermissions=exceptions)
    assert find(org) is None


def test_wildcards_in_exceptions_count_too(org: Org) -> None:
    two_steps(org)
    org.grant("projects/3", "roles/iam.workloadIdentityUser", ANN)
    org.forbid(
        ORG,
        ["iam.googleapis.com/serviceAccounts.*"],
        ["principalSet://goog/public:all"],
        exceptionPermissions=["iam.googleapis.com/*.getAccessToken"],
    )
    assert find(org) is not None


def test_a_deny_on_act_as_stops_the_path(org: Org) -> None:
    two_steps(org)
    org.custom["organizations/1/roles/c"] = ["compute.instances.create"]
    org.grant("projects/3", "roles/iam.serviceAccountUser", ANN)
    org.grant("projects/3", "organizations/1/roles/c", ANN)
    org.forbid(
        ORG, ["iam.googleapis.com/serviceAccounts.actAs"], ["principalSet://goog/public:all"]
    )
    assert find(org) is None


def test_a_deny_on_role_editing_counts_where_the_role_lives(org: Org) -> None:
    org.custom["projects/id-3/roles/mine"] = ["storage.objects.get"]
    org.grant("projects/3", "projects/id-3/roles/mine", ANN)
    org.grant(ORG, "roles/iam.roleAdmin", ANN)
    org.forbid(
        "projects/3", ["iam.googleapis.com/roles.update"], ["principalSet://goog/public:all"]
    )
    assert find(org) is None


def test_a_role_held_only_under_a_condition_stays_uncertain(org: Org) -> None:
    two_steps(org)
    org.custom["projects/id-3/roles/mine"] = ["storage.objects.get"]
    org.grant(on("a", 3), "projects/id-3/roles/mine", ANN, condition="x")
    org.grant("projects/3", "roles/iam.roleAdmin", ANN)
    found = find(org)
    assert found is not None and not found.sure


def test_projects_of_an_organization_are_not_the_organization(org: Org) -> None:
    org.custom["organizations/1/roles/p"] = [SET]
    org.grant(ORG, "organizations/1/roles/p", ANN)
    found = find(org)
    assert found is not None and found.reach == "projects"
    assert "every project in organizations/1" in found.what


def test_disabled_accounts_and_roles_give_nothing(org: Org) -> None:
    org.custom["projects/id-3/roles/off"] = [SET]
    org.disabled_roles.add("projects/id-3/roles/off")
    org.grant("projects/3", "projects/id-3/roles/off", ANN)
    two_steps(org)
    org.disabled_accounts.add(("a", 3))
    org.grant("projects/3", TOKEN, "user:bob@x.test")
    assert takeover_paths(org.build()) == []


def test_unread_deny_policies_are_mentioned(org: Org) -> None:
    two_steps(org)
    org.grant("projects/3", TOKEN, ANN)
    org.unreadable(DENY, "RESOURCE", f"{ORG}#self")
    found = [r for r in results(org, "takeover_path") if r.status is F]
    assert found and "deny policies" in found[0].detail


def test_a_domain_grant_is_for_people_not_for_groups(org: Org) -> None:
    org.grant("projects/3", "roles/owner", "domain:x.test")
    found = org.build()
    assert found.access(ANN, SET, "projects/3").verdict is Verdict.ALLOWED
    assert found.access("group:g@x.test", SET, "projects/3").verdict is Verdict.DENIED
