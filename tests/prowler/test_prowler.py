import sys
import threading
import time
from pathlib import Path

import pytest
from orgs import ORG, Org, sa

from gcpguard.identity.policy import Identity
from gcpguard.model import Status
from gcpguard.prowler.importer import import_findings
from gcpguard.prowler.runner import COMMAND as REAL_COMMAND
from gcpguard.prowler.runner import ProwlerRunner, concerned_services, prowler_unit
from gcpguard.store import Asset, Snapshot, UnitState

pytestmark = pytest.mark.process
FAKE = [sys.executable, str(Path(__file__).parent / "fake_prowler.py")]
F, U, P = Status.FAIL, Status.UNKNOWN, Status.PASS


def run(snap: Snapshot, projects: list[str], **options: object) -> ProwlerRunner:
    runner = ProwlerRunner(snap, command=FAKE, **options)  # type: ignore[arg-type]
    runner.run(projects)
    return runner


@pytest.fixture
def snap(tmp_path: Path):
    with Snapshot.create(tmp_path / "s.sqlite", scope=ORG) as snapshot:
        yield snapshot


def test_one_hanging_project_out_of_40_leaves_39_complete(snap: Snapshot) -> None:
    projects = [f"p-{n}" for n in range(40)]
    projects[27] = "p-hang"
    runner = run(snap, projects, timeout=2.5)
    states = {p: snap.state(prowler_unit(p)) for p in projects}
    assert states.pop("p-hang") is UnitState.FAILED
    assert set(states.values()) == {UnitState.COMPLETE}
    assert all(len(snap.unit_assets(prowler_unit(p))) == 3 for p in states)
    assert runner.starts <= 2 + 2 * 5  # two batches, then a binary search


def test_a_crash_is_isolated_and_a_resume_repeats_nothing(snap: Snapshot) -> None:
    run(snap, ["a", "crash", "c"])
    assert snap.state(prowler_unit("crash")) is UnitState.FAILED
    assert run(snap, ["a", "crash", "c"]).starts == 0


def test_cancel_leaves_the_rest_for_later(snap: Snapshot) -> None:
    cancel = threading.Event()
    threading.Timer(0.8, cancel.set).start()
    started = time.monotonic()
    run(snap, ["hang", "b"], cancel=cancel, timeout=60)
    assert time.monotonic() - started < 20
    assert snap.state(prowler_unit("b")) is UnitState.PENDING


def test_a_missing_prowler_is_a_gap_not_a_crash(snap: Snapshot) -> None:
    ProwlerRunner(snap, command=["no-such-program-here"]).run(["a"])
    assert snap.state(prowler_unit("a")) is UnitState.FAILED


@pytest.mark.parametrize(
    ("line", "services"),
    [
        (
            '{"module": "service", "message": "Enable https://console/apis/api/apikeys.googleapis.com/"}',
            ["apikeys"],
        ),
        (
            '{"module": "iam_service", "message": "https://essentialcontacts.googleapis.com/v1/x"}',
            ["iam"],
        ),
        ('{"module": "service", "message": "newthing.googleapis.com failed"}', ["*"]),
        ("something broke", ["*"]),
    ],
)
def test_an_error_belongs_to_a_service_when_it_says_so(line: str, services: list[str]) -> None:
    assert concerned_services(line) == services


def test_an_error_of_one_service_leaves_the_others_trusted(snap: Snapshot, tmp_path: Path) -> None:
    unit = prowler_unit("id-3")
    snap.add_units([unit])
    error = Asset("e", "prowler error", "", (), {"services": ["apikeys"], "text": "x"})
    rows = [finding("apikeys_key_exists", "k"), finding("dns_dnssec_disabled", "z"), error]
    snap.save_page(unit, rows, next_token="", gap="1 error")
    states = {r.check_id: r.status for r in import_findings(snap, identity(tmp_path))}
    assert states["prowler.apikeys_key_exists"] is U
    assert states["prowler.dns_dnssec_disabled"] is P
    assert states["prowler.incomplete"] is U


def test_the_version_is_pinned_and_isolated() -> None:
    assert REAL_COMMAND[1:] == [
        "tool", "run", "--python", "3.12", "--from", "prowler==5.55.0", "prowler",
    ]  # fmt: skip


def identity(tmp_path: Path) -> Identity:
    return Org(tmp_path / "org", {"projects/3": ORG}).build()


def test_the_detail_is_shown_not_the_title(snap: Snapshot, tmp_path: Path) -> None:
    run(snap, ["id-3"])
    found = {r.check_id: r for r in import_findings(snap, identity(tmp_path))}
    assert [found[f"prowler.{c}_check"].status for c in "abc"] == [P, F, U]
    assert found["prowler.b_check"].detail == "detail of b_check in id-3"
    assert found["prowler.b_check"].resource.project == "projects/3"


@pytest.mark.parametrize("project", ["noisy", "silent"])
def test_prowler_cannot_pass_what_it_could_not_read(
    snap: Snapshot, tmp_path: Path, project: str
) -> None:
    run(snap, [project])
    states = {r.check_id: r.status for r in import_findings(snap, identity(tmp_path))}
    assert P not in states.values()
    assert states["prowler.incomplete"] is U
    if project == "noisy":
        assert states["prowler.b_check"] is F  # a failure that was seen stays


def finding(check: str, resource: str) -> Asset:
    return Asset(
        f"{check}|{resource}", "prowler", "", (),
        {"check": check, "status": "PASS", "detail": "all good", "severity": "high",
         "resource": resource, "project": "id-3"},
    )  # fmt: skip


@pytest.mark.parametrize(
    ("check", "resource", "node", "role", "member"),
    [
        (
            "iam_sa_no_administrative_privileges",
            sa("a", 3)[15:],
            "folders/2",
            "roles/editor",
            sa("a", 3),
        ),
        (
            "iam_no_service_roles_at_project_level",
            "id-3",
            ORG,
            "roles/iam.serviceAccountUser",
            "user:ann@x.test",
        ),
        (
            "cloudstorage_bucket_public_access",
            "b",
            "folders/2",
            "roles/storage.objectViewer",
            "allUsers",
        ),
        (
            "secretmanager_secret_not_publicly_accessible",
            "s",
            ORG,
            "roles/viewer",
            "allAuthenticatedUsers",
        ),
    ],
)
def test_inherited_access_overrules_prowlers_pass(
    snap: Snapshot, tmp_path: Path, check: str, resource: str, node: str, role: str, member: str
) -> None:
    org = Org(tmp_path / "org", {"folders/2": ORG, "projects/3": "folders/2"})
    org.account("a", 3)
    unit = prowler_unit("id-3")
    snap.add_units([unit])
    snap.save_page(unit, [finding(check, resource)], next_token="")
    before = import_findings(snap, org.build())
    assert [r.status for r in before] == [P]
    org.snap.close()

    org = Org(tmp_path / "org2", {"folders/2": ORG, "projects/3": "folders/2"})
    org.account("a", 3)
    org.grant(node, role, member)
    result = import_findings(snap, org.build())[0]
    assert result.status is F
    assert "all good" in result.other_answer and node in result.detail
