from pathlib import Path

import pytest
from orgs import ORG, Org, sa

from gcpguard.checks.engine import Context
from gcpguard.model import Status
from gcpguard.review.exceptions import FileMistake
from gcpguard.review.rules import check_rules, read_rules
from gcpguard.store import Asset, Unit

F, U, P, N = Status.FAIL, Status.UNKNOWN, Status.PASS, Status.NOT_APPLICABLE
POLICY = "orgpolicy.googleapis.com/Policy"


@pytest.fixture
def org(tmp_path: Path):
    made = Org(tmp_path / "o", {"folders/2": ORG, "projects/3": "folders/2", "projects/4": ORG})
    made.groups = {"interns@x.test": ["user:ian@x.test"], "admins@x.test": ["user:ann@x.test"]}
    made.grant(ORG, "roles/viewer", "group:interns@x.test", "group:admins@x.test")
    yield made
    made.snap.close()


def states(org: Org, tmp_path: Path, text: str) -> list[tuple[Status, str]]:
    path = tmp_path / "rules.yaml"
    path.write_text(text, encoding="utf-8")
    identity = org.build()
    unit = Unit(POLICY, "RESOURCE", ORG)
    org.snap.add_units([unit])
    data = {"name": f"{ORG}/policies/iam.x", "spec": {"rules": [{"enforce": True}]}}
    org.snap.save_page(unit, [Asset("//p", POLICY, "", (), data)], next_token="")
    results = check_rules(read_rules(path), identity, Context(org.snap))
    return [(r.status, r.detail) for r in results]


CONTROL = """
rules:
  - name: interns stay out of production
    cannot_control: {who: ["group:interns@x.test"], what: [projects/id-3]}
"""


def test_cannot_control_passes_when_there_is_no_way(org: Org, tmp_path: Path) -> None:
    assert [s for s, _ in states(org, tmp_path, CONTROL)] == [P]


def test_cannot_control_finds_a_path_not_only_a_grant(org: Org, tmp_path: Path) -> None:
    org.account("a", 4)
    org.grant("projects/4", "roles/iam.serviceAccountTokenCreator", "group:interns@x.test")
    org.grant("folders/2", "roles/owner", sa("a", 4))
    [(status, detail)] = states(org, tmp_path, CONTROL)
    assert status is F and "a@id-4" in detail


def test_cannot_control_finds_a_known_admin(org: Org, tmp_path: Path) -> None:
    org.grant("folders/2", "roles/owner", "group:interns@x.test")
    assert states(org, tmp_path, CONTROL)[0][0] is F


def test_cannot_control_is_unknown_when_grants_are_missing(org: Org, tmp_path: Path) -> None:
    org.unreadable("*", "IAM_POLICY", "folders/2#self")
    assert states(org, tmp_path, CONTROL)[0][0] is U


ONLY = """
rules:
  - name: owners
    only_members:
      role: roles/owner
      on: projects/3
      members: ["group:admins@x.test", "serviceAccount:*@id-3.iam.gserviceaccount.com"]
"""


def test_only_members(org: Org, tmp_path: Path) -> None:
    org.grant(
        "projects/3",
        "roles/owner",
        "group:admins@x.test",
        "serviceAccount:x@id-3.iam.gserviceaccount.com",
    )
    assert [s for s, _ in states(org, tmp_path, ONLY)] == [P]
    org.snap.close()


def test_only_members_sees_inherited_grants(org: Org, tmp_path: Path) -> None:
    org.grant("folders/2", "roles/owner", "user:bob@x.test")
    [(status, detail)] = states(org, tmp_path, ONLY)
    assert status is F and "bob" in detail and "folders/2" in detail


@pytest.mark.parametrize(("constraint", "want"), [("iam.x", P), ("iam.y", F)])
def test_org_policy_enforced(org: Org, tmp_path: Path, constraint: str, want: Status) -> None:
    text = f"rules:\n  - name: p\n    org_policy_enforced: {{constraint: {constraint}, on: projects/3}}\n"
    assert states(org, tmp_path, text)[0][0] is want


def test_a_rule_about_nobody_warns_about_the_spelling(org: Org, tmp_path: Path) -> None:
    [(status, detail)] = states(org, tmp_path, CONTROL.replace("interns@", "intrens@"))
    assert status is N and "group:interns@x.test" in detail


def test_a_rule_about_an_unknown_place_warns_too(org: Org, tmp_path: Path) -> None:
    [(status, detail)] = states(org, tmp_path, CONTROL.replace("id-3", "id-33"))
    assert status is N and "id-3" in detail


@pytest.mark.parametrize(
    ("text", "line", "words"),
    [
        ("rules:\n  - name: a\n", 2, "one of"),
        ("rules:\n  - cannot_control: {who: [a], what: [projects/x]}\n", 2, "name"),
        ("rules:\n  - name: a\n    cannot_controll: {}\n", 3, "cannot_control"),
        ("rules:\n  - name: a\n    cannot_control: {who: [bob], what: [projects/x]}\n", 3, "user:"),
        ("rules:\n  - name: a\n    cannot_control: {who: [user:b@x], what: [x]}\n", 3, "projects/"),
        (
            "rules:\n  - name: a\n    only_members: {role: owner, on: projects/x, members: []}\n",
            3,
            "roles/",
        ),
        (
            "rules:\n  - name: a\n    severity: huge\n    org_policy_enforced: {constraint: x, on: projects/x}\n",
            3,
            "severity",
        ),
    ],
)
def test_mistakes_name_the_line(tmp_path: Path, text: str, line: int, words: str) -> None:
    path = tmp_path / "rules.yaml"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(FileMistake) as caught:
        read_rules(path)
    assert f"line {line}" in str(caught.value) and words in str(caught.value)


def test_a_role_with_a_spelling_mistake_is_never_a_pass(org: Org, tmp_path: Path) -> None:
    [(status, detail)] = states(org, tmp_path, ONLY.replace("roles/owner", "roles/ownr"))
    assert status is N and "roles/ownr" in detail
