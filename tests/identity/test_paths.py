import random
from pathlib import Path

import pytest
from orgs import ORG, Org, sa

from gcpguard.identity.paths import Path as Takeover
from gcpguard.identity.paths import takeover_paths

ANN = "user:ann@x.test"
TOKEN = "roles/iam.serviceAccountTokenCreator"


@pytest.fixture
def org(tmp_path: Path) -> Org:
    return Org(tmp_path, {"folders/2": ORG, "projects/3": "folders/2", "projects/4": ORG})


def find(org: Org, who: str = ANN, **options: int) -> Takeover | None:
    return next((p for p in takeover_paths(org.build(), **options) if p.origin == who), None)


def on(name: str, project: int) -> str:
    email = sa(name, project).split(":")[1]
    return f"//iam.googleapis.com/projects/id-{project}/serviceAccounts/{email}"


def test_two_steps_of_impersonation(org: Org) -> None:
    a, b = org.account("a", 3), org.account("b", 4)
    org.grant(on("a", 3), TOKEN, ANN)
    org.grant(on("b", 4), TOKEN, a)
    org.grant(ORG, "roles/resourcemanager.organizationAdmin", b)
    found = find(org)
    assert found is not None and found.sure
    assert [s.becomes for s in found.steps] == [a, b]
    assert (found.target, len(found.steps)) == (ORG, 2)


def test_the_policy_of_an_account_can_be_named_by_its_number(org: Org) -> None:
    org.account("a", 3)
    org.grant("//iam.googleapis.com/projects/id-3/serviceAccounts/90", TOKEN, ANN)
    org.grant("projects/3", "roles/owner", sa("a", 3))
    assert find(org) is not None


@pytest.mark.parametrize(
    "permission",
    [
        "iam.serviceAccounts.getAccessToken",
        "iam.serviceAccountKeys.create",
        "iam.serviceAccounts.signBlob",
        "iam.serviceAccounts.signJwt",
        "iam.serviceAccounts.setIamPolicy",
    ],
)
def test_each_permission_is_one_step(org: Org, permission: str) -> None:
    org.account("a", 3)
    org.custom["organizations/1/roles/x"] = [permission]
    org.grant("projects/3", "organizations/1/roles/x", ANN)
    org.grant(ORG, "roles/resourcemanager.organizationAdmin", sa("a", 3))
    found = find(org)
    assert found is not None and len(found.steps) == 1
    assert permission in found.steps[0].permission


def test_implicit_delegation_needs_a_second_account(org: Org) -> None:
    a = org.account("a", 3)
    org.account("b", 4)
    org.custom["organizations/1/roles/d"] = ["iam.serviceAccounts.implicitDelegation"]
    org.grant(on("a", 3), "organizations/1/roles/d", ANN)
    org.grant("projects/3", "roles/owner", a)
    assert find(org) is None  # delegation alone never gives a's own token
    org.snap.close()


@pytest.mark.parametrize("last", ["getAccessToken", "signBlob", "signJwt"])
def test_implicit_delegation_chain(org: Org, last: str) -> None:
    org.custom["organizations/1/roles/last"] = [f"iam.serviceAccounts.{last}"]
    a, b = org.account("a", 3), org.account("b", 4)
    org.custom["organizations/1/roles/d"] = ["iam.serviceAccounts.implicitDelegation"]
    org.grant(on("a", 3), "organizations/1/roles/d", ANN)
    org.grant(on("b", 4), "organizations/1/roles/last", a)
    org.grant(ORG, "roles/resourcemanager.organizationAdmin", b)
    found = find(org)
    assert found is not None and [s.becomes for s in found.steps] == [a, b]


@pytest.mark.parametrize(
    ("permissions", "works"),
    [
        (["compute.instances.create"], True),
        (["cloudfunctions.functions.create"], True),
        (["run.services.create"], True),
        (["cloudbuild.builds.create"], True),
        (["run.jobs.create", "run.jobs.run"], True),
        (["run.jobs.create"], False),
        ([], False),
    ],
)
def test_act_as_needs_something_to_run(org: Org, permissions: list[str], works: bool) -> None:
    org.account("a", 3)
    org.custom["organizations/1/roles/c"] = permissions
    org.grant("projects/3", "roles/iam.serviceAccountUser", ANN)
    org.grant("projects/3", "organizations/1/roles/c", ANN)
    org.grant(ORG, "roles/resourcemanager.organizationAdmin", sa("a", 3))
    assert (find(org) is not None) is works


def test_a_custom_role_with_set_policy_is_a_hidden_admin(org: Org) -> None:
    org.custom["projects/id-3/roles/helper"] = ["resourcemanager.projects.setIamPolicy"]
    org.grant("projects/3", "projects/id-3/roles/helper", ANN)
    found = find(org)
    assert found is not None and len(found.steps) == 1
    assert (found.target, found.steps[0].role) == ("projects/3", "projects/id-3/roles/helper")


def test_editing_a_role_that_you_already_hold(org: Org) -> None:
    org.custom["projects/id-3/roles/mine"] = ["storage.objects.get"]
    org.grant("projects/3", "projects/id-3/roles/mine", ANN)
    org.grant("projects/3", "roles/iam.roleAdmin", ANN)
    found = find(org)
    assert found is not None and found.target == "projects/3"
    assert "iam.roles.update" in found.steps[0].permission


def test_editing_a_role_you_do_not_hold_gives_nothing(org: Org) -> None:
    org.custom["projects/id-3/roles/other"] = ["storage.objects.get"]
    org.grant("projects/3", "projects/id-3/roles/other", "user:bob@x.test")
    org.grant("projects/3", "roles/iam.roleAdmin", ANN)
    assert find(org) is None


def test_known_admins_are_not_reported_as_paths(org: Org) -> None:
    org.account("a", 3)
    org.grant("projects/3", "roles/owner", ANN)
    assert find(org) is None


def test_an_owner_of_one_project_who_reaches_the_organization(org: Org) -> None:
    org.account("a", 3)
    org.grant("projects/3", "roles/owner", ANN)
    org.grant(ORG, "roles/resourcemanager.organizationAdmin", sa("a", 3))
    found = find(org)
    assert found is not None and found.target == ORG


def test_groups_do_not_cost_a_step(org: Org) -> None:
    a = org.account("a", 3)
    org.groups = {"g@x.test": [ANN, a], "admins@x.test": ["group:g@x.test"]}
    org.grant("projects/3", TOKEN, ANN)
    org.grant(ORG, "roles/resourcemanager.organizationAdmin", "group:admins@x.test")
    assert find(org) is None  # Ann is an admin already
    org.snap.close()


def test_a_deny_policy_blocks_the_path(org: Org) -> None:
    org.account("a", 3)
    org.grant("projects/3", TOKEN, ANN)
    org.grant(ORG, "roles/resourcemanager.organizationAdmin", sa("a", 3))
    org.forbid(
        "folders/2",
        ["iam.googleapis.com/serviceAccounts.*"],
        ["principal://goog/subject/ann@x.test"],
    )
    assert find(org) is None


def test_denying_one_permission_does_not_hide_the_others(org: Org) -> None:
    org.account("a", 3)
    org.custom["organizations/1/roles/x"] = [
        "iam.serviceAccounts.getAccessToken",
        "iam.serviceAccountKeys.create",
    ]
    org.grant("projects/3", "organizations/1/roles/x", ANN)
    org.grant(ORG, "roles/resourcemanager.organizationAdmin", sa("a", 3))
    org.forbid(
        ORG,
        ["iam.googleapis.com/serviceAccounts.getAccessToken"],
        ["principalSet://goog/public:all"],
    )
    found = find(org)
    assert found is not None and found.steps[0].permission == "iam.serviceAccountKeys.create"


def test_a_condition_makes_the_path_uncertain(org: Org) -> None:
    org.account("a", 3)
    org.grant("projects/3", TOKEN, ANN, condition="request.time < x")
    org.grant(ORG, "roles/resourcemanager.organizationAdmin", sa("a", 3))
    found = find(org)
    assert found is not None and not found.sure
    assert "condition" in found.doubt


def test_a_sure_path_is_preferred_over_a_shorter_uncertain_one(org: Org) -> None:
    a, b = org.account("a", 3), org.account("b", 4)
    org.grant(ORG, "roles/resourcemanager.organizationAdmin", b)
    org.grant("projects/4", TOKEN, ANN, condition="x")
    org.grant("projects/3", TOKEN, ANN)
    org.grant("projects/4", TOKEN, a)
    found = find(org)
    assert found is not None and found.sure and len(found.steps) == 2


def test_paths_longer_than_four_steps_are_not_reported(org: Org) -> None:
    chain = [ANN, *(org.account(f"s{n}", 3) for n in range(5))]
    for n in range(5):
        org.grant(on(f"s{n}", 3), TOKEN, chain[n])
    org.grant(ORG, "roles/resourcemanager.organizationAdmin", chain[-1])
    org_paths = {p.origin: len(p.steps) for p in takeover_paths(org.build())}
    assert ANN not in org_paths
    assert org_paths[chain[1]] == 4


def test_everyone_on_the_internet_is_an_origin(org: Org) -> None:
    org.account("a", 3)
    org.grant(on("a", 3), TOKEN, "allUsers")
    org.grant("projects/3", "roles/owner", sa("a", 3))
    assert find(org, "allUsers") is not None


def test_a_public_owner_is_a_takeover_not_an_administrator(org: Org) -> None:
    org.grant("projects/3", "roles/owner", "allUsers")
    org.grant("projects/4", "roles/viewer", ANN)
    found = takeover_paths(org.build())
    assert [(p.origin, p.target, p.sure) for p in found] == [("allUsers", "projects/3", True)]


def test_google_service_agents_are_not_reported(org: Org) -> None:
    agent = "serviceAccount:service-3@compute-system.iam.gserviceaccount.com"
    org.account("a", 3)
    org.grant("projects/3", TOKEN, agent)
    org.grant("projects/3", "roles/owner", sa("a", 3))
    assert find(org, agent) is None


def test_the_best_cut_closes_the_most_paths(org: Org) -> None:
    hub, top = org.account("hub", 3), org.account("top", 4)
    for n in range(5):
        org.grant(on("hub", 3), TOKEN, f"user:u{n}@x.test")
    org.grant(on("top", 4), TOKEN, hub)
    org.grant(ORG, "roles/resourcemanager.organizationAdmin", top)
    paths = takeover_paths(org.build())
    people = [p for p in paths if p.origin.startswith("user:")]
    assert len(people) == 5
    for path in people:
        assert path.steps[path.cut].becomes == top
        assert path.cut_closes == 6  # five people and the hub itself


def brute(edges: dict[str, set[str]], start: str, admins: set[str]) -> int | None:
    level, seen = {start}, {start}
    for steps in range(1, 5):
        level = {n for m in level for n in edges.get(m, set())} - seen
        if level & admins:
            return steps
        seen |= level
    return None


@pytest.mark.parametrize("seed", range(40))
def test_random_graphs_match_brute_force(seed: int, tmp_path: Path) -> None:
    rng = random.Random(seed)
    org = Org(tmp_path, {"projects/3": ORG})
    people = [f"user:u{n}@x.test" for n in range(4)]
    accounts = [org.account(f"s{n}", 3) for n in range(7)]
    edges: dict[str, set[str]] = {}
    for n, target in enumerate(accounts):
        for who in rng.sample(people + accounts, rng.randint(0, 2)):
            if who != target:
                org.grant(on(f"s{n}", 3), TOKEN, who)
                edges.setdefault(who, set()).add(target)
    admins = set(rng.sample(accounts, rng.randint(1, 2)))
    org.grant(ORG, "roles/resourcemanager.organizationAdmin", *admins)
    found = {p.origin: len(p.steps) for p in takeover_paths(org.build())}
    want = {
        who: steps
        for who in {*people, *accounts} - admins
        if (steps := brute(edges, who, admins)) is not None
    }
    assert found == want
