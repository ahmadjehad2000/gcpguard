from collections.abc import Callable
from pathlib import Path

import pytest
from orgs import DENY, ORG, Org

from gcpguard.identity.policy import Verdict

SET = "resourcemanager.projects.setIamPolicy"
P3 = "projects/3"
ANN = "user:ann@x.test"
A, D, U = Verdict.ALLOWED, Verdict.DENIED, Verdict.UNKNOWN


@pytest.fixture
def org(tmp_path: Path) -> Org:
    return Org(tmp_path, {"folders/2": ORG, P3: "folders/2", "projects/4": ORG})


def deny(*principals: str, **more: object) -> Callable[[Org], None]:
    return lambda o: o.forbid(
        "folders/2",
        ["cloudresourcemanager.googleapis.com/projects.setIamPolicy"],
        [*principals],
        **more,
    )


CASES: list[tuple[str, Callable[[Org], None], str, Verdict]] = [
    ("nothing", lambda o: o.grant(P3, "roles/viewer", ANN), ANN, D),
    ("on the project", lambda o: o.grant(P3, "roles/owner", ANN), ANN, A),
    ("from the folder", lambda o: o.grant("folders/2", "roles/owner", ANN), ANN, A),
    ("from the organization", lambda o: o.grant(ORG, "roles/owner", ANN), ANN, A),
    ("not from a sibling", lambda o: o.grant("projects/4", "roles/owner", ANN), ANN, D),
    ("letters do not matter", lambda o: o.grant(P3, "roles/owner", "user:Ann@X.test"), ANN, A),
    ("public", lambda o: o.grant(P3, "roles/owner", "allAuthenticatedUsers"), ANN, A),
    ("a domain", lambda o: o.grant(P3, "roles/owner", "domain:x.test"), ANN, A),
    ("another domain", lambda o: o.grant(P3, "roles/owner", "domain:y.test"), ANN, D),
    (
        "a condition",
        lambda o: o.grant(P3, "roles/owner", ANN, condition="request.time < x"),
        ANN,
        U,
    ),
    (
        "a condition beside a plain grant",
        lambda o: (
            o.grant(P3, "roles/owner", ANN, condition="x"),
            o.grant(ORG, "roles/owner", ANN),
        ),
        ANN,
        A,
    ),
    ("a role nobody could read", lambda o: o.grant(P3, "projects/id-3/roles/odd", ANN), ANN, U),
    ("a deleted person", lambda o: o.grant(P3, "roles/owner", f"deleted:{ANN}?uid=1"), ANN, D),
]


@pytest.mark.parametrize(("name", "setup", "who", "want"), CASES, ids=[c[0] for c in CASES])
def test_grants(org: Org, name: str, setup: Callable[[Org], None], who: str, want: Verdict) -> None:
    setup(org)
    assert org.build().access(who, SET, P3).verdict is want


DENIES: list[tuple[str, Callable[[Org], None], Verdict]] = [
    ("the person", deny("principal://goog/subject/ann@x.test"), D),
    ("everyone", deny("principalSet://goog/public:all"), D),
    ("a group", deny("principalSet://goog/group/g@x.test"), D),
    ("somebody else", deny("principal://goog/subject/bob@x.test"), A),
    ("a kind we do not know", deny("principalSet://goog/something/new"), U),
    ("a customer", deny("principalSet://goog/cloudIdentityCustomerId/C1"), U),
    (
        "an exception for the person",
        deny(
            "principalSet://goog/public:all",
            exceptionPrincipals=["principal://goog/subject/ann@x.test"],
        ),
        A,
    ),
    (
        "an exception through a group",
        deny(
            "principalSet://goog/public:all",
            exceptionPrincipals=["principalSet://goog/group/g@x.test"],
        ),
        A,
    ),
    (
        "an exception for the permission",
        deny(
            "principalSet://goog/public:all",
            exceptionPermissions=["cloudresourcemanager.googleapis.com/projects.setIamPolicy"],
        ),
        A,
    ),
    (
        "only under a condition",
        deny("principalSet://goog/public:all", denialCondition={"expression": "x"}),
        U,
    ),
]


@pytest.mark.parametrize(("name", "setup", "want"), DENIES, ids=[c[0] for c in DENIES])
def test_deny_policies(org: Org, name: str, setup: Callable[[Org], None], want: Verdict) -> None:
    org.grant(P3, "roles/owner", ANN)
    org.groups["g@x.test"] = [ANN]
    org.grant(ORG, "roles/viewer", "group:g@x.test")
    setup(org)
    assert org.build().access(ANN, SET, P3).verdict is want


def test_a_wildcard_deny(org: Org) -> None:
    org.grant(P3, "roles/owner", ANN)
    org.forbid(
        ORG, ["cloudresourcemanager.googleapis.com/projects.*"], ["principalSet://goog/public:all"]
    )
    assert org.build().access(ANN, SET, P3).verdict is D


def test_a_deny_policy_without_visible_rules_is_unknown(org: Org) -> None:
    org.grant(P3, "roles/owner", ANN)
    org.deny.append((P3, {}))
    assert org.build().access(ANN, SET, P3).verdict is U


def test_nested_groups_and_loops(org: Org) -> None:
    org.groups = {
        "a@x.test": ["group:b@x.test"],
        "b@x.test": ["group:c@x.test", "group:a@x.test"],
        "c@x.test": [ANN],
    }
    org.grant("folders/2", "roles/owner", "group:A@x.test")
    found = org.build().access(ANN, SET, P3)
    assert found.verdict is A
    text = " ".join(found.why)
    for word in ("a@x.test", "folders/2", "roles/owner"):
        assert word in text


def test_an_unreadable_group_is_unknown_for_everyone_who_might_be_inside(org: Org) -> None:
    org.groups = {"a@x.test": None}
    org.grant(P3, "roles/owner", "group:a@x.test")
    found = org.build().access(ANN, SET, P3)
    assert found.verdict is U and "a@x.test" in " ".join(found.why)


@pytest.mark.parametrize(
    "broken",
    [("*", "IAM_POLICY", f"{ORG}#self"), (DENY, "RESOURCE", f"{ORG}#self")],
    ids=["grants", "deny policies"],
)
def test_unreadable_parents(org: Org, broken: tuple[str, str, str]) -> None:
    org.grant(P3, "roles/viewer", ANN)
    org.unreadable(*broken)
    # Without all grants "no" cannot be proven. Missing deny policies do not hide a grant.
    want = U if broken[0] == "*" else D
    assert org.build().access(ANN, SET, P3).verdict is want


@pytest.mark.parametrize(
    ("word", "role", "want"),
    [
        ("projectOwner", "roles/owner", A),
        ("projectEditor", "roles/owner", D),
        ("projectViewer", "roles/viewer", A),
    ],
)
def test_convenience_members(org: Org, word: str, role: str, want: Verdict) -> None:
    org.grant("projects/4", role, ANN)
    org.grant(P3, "roles/owner", f"{word}:id-4")
    assert org.build().access(ANN, SET, P3).verdict is want


def test_workload_identity(org: Org) -> None:
    pool = "iam.googleapis.com/projects/4/locations/global/workloadIdentityPools/ci"
    org.grant(P3, "roles/owner", f"principalSet://{pool}/*")
    found = org.build()
    assert found.access(f"principal://{pool}/subject/repo", SET, P3).verdict is A
    assert found.access(f"principalSet://{pool}/attribute.repo/a", SET, P3).verdict is A
    assert found.access(f"principal://{pool}2/subject/repo", SET, P3).verdict is D


def test_access_boundaries_make_an_allow_uncertain(org: Org) -> None:
    from gcpguard.store import Asset

    org.grant(P3, "roles/owner", ANN)
    kind = "iam.googleapis.com/PolicyBinding"
    org.extra = [Asset("//iam/b", kind, "", (), {"policyKind": "PRINCIPAL_ACCESS_BOUNDARY"})]
    found = org.build().access(ANN, SET, P3)
    assert found.verdict is U and "boundary" in " ".join(found.why)
