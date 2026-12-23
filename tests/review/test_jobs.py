"""The action plan as jobs. A mistake here could take something offline."""

import pytest
from test_review_plan import fail

from gcpguard.checks.engine import load_checks
from gcpguard.export.data import IDENTITY_TITLES
from gcpguard.model import Completeness, Evidence, Resource, Result, Severity, Source, decide
from gcpguard.review.diff import Changes
from gcpguard.review.exceptions import accept
from gcpguard.review.jobs import IDENTITY_JOBS, Job, by_hand, item_name, make_jobs
from gcpguard.review.plan import make_plan

FULL = (Evidence("u", Completeness.COMPLETE),)
ACCESS_OFF = "network.google_access_off"


# A person read what these changes do. Each one only adds something, and costs money at most.
HARMLESS = {
    "alloydb.no_backups", "artifact.scanning_off", "bigtable.no_backups",
    "bigtable.no_delete_protection", "firestore.no_delete_protection", "firestore.no_recovery",
    "gke.logs_off", "gke.no_workload_identity", "logging.audit_excluded",
    "logging.short_retention", "logging.sink_disabled", "network.firewall_logs_off",
    "network.google_access_off", "network.nat_logs_off", "scheduler.no_identity",
    "spanner.no_backups", "spanner.no_drop_protection", "sql.no_password_policy",
}  # fmt: skip


def jobs_of(results: list[Result], changes: Changes | None = None) -> list[Job]:
    return make_jobs(make_plan(results), results, changes)


def grant(node: str, role: str = "roles/run.invoker", check: str = "public_access") -> Result:
    values = {"grant_node": node, "grant_role": role, "grant_member": "allUsers"}
    return decide(
        f"identity.{check}", Resource(node, "x/T", "projects/3"), True, FULL,
        severity=Severity.HIGH, part=f"allUsers|{role}", source=Source.IDENTITY,
        values=tuple(values.items()),
    )  # fmt: skip


def test_the_same_change_on_many_resources_is_one_job() -> None:
    results = [fail(ACCESS_OFF, f"n{i}", severity=Severity.LOW) for i in range(46)]
    jobs = jobs_of([*results, fail("redis.no_auth", "r")])
    assert [(j.title, len(j.actions)) for j in jobs] == [
        ("Switch on Private Google Access", 46),
        ("Ask for a password in Redis", 1),
    ]
    assert jobs[0].failures == 46


def test_every_failure_is_in_exactly_one_job() -> None:
    results = [
        fail("gke.control_plane_open", "c1"),
        fail("gke.control_plane_any_ip", "c1"),
        fail("gke.control_plane_open", "c2"),
        fail("prowler.some_check", "x"),
        grant("//run.googleapis.com/projects/p/locations/l/services/a"),
        grant("projects/1", "roles/viewer", "deleted_member"),
    ]
    jobs = jobs_of(results)
    keys = [r.key for j in jobs for a in j.actions for r in a.closes]
    assert sorted(keys) == sorted(r.key for r in results)


def test_accepted_items_are_apart_and_never_a_change() -> None:
    results = [fail("redis.no_auth", "a"), accept(fail("redis.no_auth", "b"), "a test cache")]
    (job,) = jobs_of(results)
    assert [item_name(a) for a in job.actions] == ["a"]
    assert [r.resource.name.rsplit("/", 1)[-1] for r in job.accepted] == ["b"]


def test_two_secrets_of_one_service_can_be_told_apart() -> None:
    check = "run.secret_in_variables"
    results = [fail(check, "a", part=p, your_variable=p) for p in ("API_KEY", "DB_PASSWORD")]
    (job,) = jobs_of(results)
    assert [item_name(a) for a in job.actions] == ["a  API_KEY", "a  DB_PASSWORD"]


def test_one_answer_never_hides_a_second_problem() -> None:
    results = [
        fail("compute.secret_in_metadata", "vm", part=f"metadata.items[{i}]") for i in range(2)
    ]
    (job,) = jobs_of(results)
    assert len(job.actions) == 2, "one key name would take away only one of the two secrets"


def test_access_that_somebody_accepted_is_named_in_every_job() -> None:
    node = "//run.googleapis.com/projects/p/locations/l/services/website"
    path = grant(node, check="takeover_path")
    (job,) = jobs_of([path, accept(grant(node), "the website (accepted by ann until 2027-06-30)")])
    assert "ann" in job.accepted_elsewhere(job.actions[0])


def test_only_what_is_proven_to_be_gone_counts_as_fixed() -> None:
    open_, gone, lost = (fail(ACCESS_OFF, name) for name in "abc")
    (job,) = jobs_of([open_], Changes(new=(), fixed=(gone,), lost=(lost,), back=()))
    assert job.fixed == 1


def test_taking_access_away_is_never_chosen_for_you() -> None:
    (public,) = jobs_of([grant("//run.googleapis.com/projects/p/locations/l/services/website")])
    assert public.choose_first
    assert "website" in item_name(public.actions[0])
    (deleted,) = jobs_of([grant("projects/1", check="deleted_member")])
    assert not deleted.choose_first


def test_one_careful_failure_makes_the_whole_job_careful() -> None:
    # One command closes both. The worse one alone would not ask for care.
    results = [
        fail("gke.no_workload_identity", "c", severity=Severity.CRITICAL, fix="gcloud same {name}"),
        fail("run.public_ingress", "c", severity=Severity.LOW, fix="gcloud same {name}"),
    ]
    (job,) = jobs_of(results)
    assert (job.key, job.choose_first) == ("gke.no_workload_identity", True)


@pytest.mark.parametrize("check", load_checks().values(), ids=lambda c: c.id)
def test_every_check_says_what_to_do(check: object) -> None:
    from gcpguard.checks.engine import Check

    assert isinstance(check, Check)
    assert 8 <= len(check.job) <= 52, "a job needs a short instruction"
    assert not check.job.endswith(".")
    assert check.job != check.finding
    if not check.choose_first and not by_hand(check.fix):
        assert check.id in HARMLESS, "can this change stop something? Then set choose_first"


def test_the_words_of_all_jobs_are_different() -> None:
    words = [check.job for check in load_checks().values()] + list(IDENTITY_JOBS.values())
    assert len(words) == len(set(words))
    assert set(IDENTITY_JOBS) == set(IDENTITY_TITLES)


@pytest.mark.parametrize(
    "check",
    ["network.all_ports_open", "sql.root_from_anywhere", "iam.uploaded_key", "redis.no_auth",
     "storage.old_hmac_key", "run.public_ingress", "run.invoker_check_off", "storage.open_cors",
     "network.admin_ports_open", "compute.secret_in_template", "gke.cluster_admin"],
)  # fmt: skip
def test_these_jobs_start_with_nothing_chosen(check: str) -> None:
    assert load_checks()[check].choose_first
