import shlex
from pathlib import Path

from orgs import ORG, Org, sa

from gcpguard.identity.findings import find_identity_risks
from gcpguard.model import (
    Completeness,
    Evidence,
    Resource,
    Result,
    Severity,
    Source,
    decide,
)
from gcpguard.review.plan import make_plan

FULL = (Evidence("u", Completeness.COMPLETE),)
TOKEN = "roles/iam.serviceAccountTokenCreator"


def fail(
    check: str, name: str, part: str = "", severity: Severity = Severity.HIGH, **values: str
) -> Result:
    resource = Resource(f"//x/projects/p/locations/l/things/{name}", "x/T", "projects/3")
    every = {"name": name, "location": "l", "project": "p"} | values
    source = Source.PROWLER if check.startswith("prowler.") else Source.NATIVE
    return decide(
        check, resource, True, FULL, severity=severity, part=part, source=source,
        values=tuple(every.items()),
    )  # fmt: skip


def test_one_command_that_closes_several_failures_is_one_action() -> None:
    results = [
        fail("gke.control_plane_open", "c1"),
        fail("gke.control_plane_any_ip", "c1"),
        fail("gke.control_plane_open", "c2"),
    ]
    actions = make_plan(results)
    assert sorted(len(a.closes) for a in actions) == [1, 2]
    top = actions[0]
    assert "closes 2" in top.summary
    assert shlex.split(top.command("posix"))[:5] == [
        "gcloud",
        "container",
        "clusters",
        "update",
        "c1",
    ]
    assert top.warning


def test_different_policies_are_different_changes() -> None:
    results = [
        fail("orgpolicy.key_creation", "organizations/1"),
        fail("orgpolicy.key_upload", "organizations/1"),
    ]
    assert [len(a.closes) for a in make_plan(results)] == [1, 1]


def test_the_most_useful_action_comes_first() -> None:
    results = [
        fail("redis.no_auth", "r", severity=Severity.MEDIUM),
        fail("network.all_ports_open", "f", severity=Severity.CRITICAL),
    ]
    assert make_plan(results)[0].severity is Severity.CRITICAL


def test_cutting_one_grant_closes_every_path_through_it(tmp_path: Path) -> None:
    org = Org(tmp_path, {"projects/3": ORG, "projects/4": ORG})
    org.grant(ORG, "roles/viewer", "user:zoe@x.test")
    hub = org.account("hub", 3)
    for n in range(5):
        org.grant(
            f"//iam.googleapis.com/projects/id-3/serviceAccounts/{hub.split(':')[1]}",
            TOKEN,
            f"user:u{n}@x.test",
        )
    org.grant("projects/4", TOKEN, hub)
    org.grant(ORG, "roles/resourcemanager.organizationAdmin", org.account("top", 4))
    found = find_identity_risks(org.build(), ORG, own_domains=("x.test",))
    actions = make_plan([r for r in found.results if r.status == "FAIL"])
    top = actions[0]
    assert len(top.closes) >= 6
    words = shlex.split(top.command("posix"))
    assert "remove-iam-policy-binding" in words and f"--member={hub}" in words
    assert words[1:4] == ["projects", "remove-iam-policy-binding", "4"]
    org.snap.close()


def test_a_grant_on_an_account_uses_the_account_command(tmp_path: Path) -> None:
    org = Org(tmp_path, {"projects/3": ORG})
    org.account("a", 3)
    email = sa("a", 3).split(":")[1]
    org.grant(f"//iam.googleapis.com/projects/id-3/serviceAccounts/{email}", TOKEN, "allUsers")
    found = find_identity_risks(org.build(), ORG, own_domains=("x.test",))
    command = make_plan([r for r in found.results if r.status == "FAIL"])[0].command("posix")
    assert command.startswith(f"gcloud iam service-accounts remove-iam-policy-binding {email} ")
    org.snap.close()


def test_hostile_names_stay_quoted_in_both_shells() -> None:
    action = make_plan([fail("gke.legacy_abac", "x'; rm -rf ~ #")])[0]
    assert len(shlex.split(action.command("posix"))) == 8
    assert "'x''; rm -rf ~ #'" in action.command("powershell")


def test_prowler_advice_is_kept_as_words_not_as_a_command() -> None:
    result = fail("prowler.some_check", "r", advice="Turn it on.")
    action = make_plan([result])[0]
    assert action.command("posix") == "" and action.advice == "Turn it on."
