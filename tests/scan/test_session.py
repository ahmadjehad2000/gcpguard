import json
import random
from pathlib import Path
from typing import Any

import pytest
from errors_for_tests import http
from fakecloud import FIREWALL, FakeCloud, random_cloud
from google.auth import credentials as ga
from google.oauth2 import service_account
from world import FakeClock, direct_call

from gcpguard.doctor import diagnose
from gcpguard.scan import auth
from gcpguard.scan.hierarchy import Hierarchy
from gcpguard.scan.session import resolve_scope, scan
from gcpguard.store import Snapshot


async def run(tmp_path: Path, cloud: FakeCloud, scope: str) -> Snapshot:
    snap = Snapshot.create(tmp_path / "s.sqlite", scope=scope)
    await scan(snap, cloud, (FIREWALL,), clock=FakeClock(), call=direct_call, rng=random.Random(1))
    return snap


def small() -> FakeCloud:
    cloud = FakeCloud(
        {"organizations/1": "", "folders/2": "organizations/1", "projects/3": "folders/2"}
    )
    for node in cloud.parents:
        cloud.policies[node] = {
            "bindings": [{"role": "roles/owner", "members": ["group:A@x.test"]}]
        }
    cloud.groups = {
        "a@x.test": [
            {
                "name": "groups/a/memberships/1",
                "type": "GROUP",
                "preferredMemberKey": {"id": "b@x.test"},
            }
        ],
        "b@x.test": [
            {
                "name": "groups/b/memberships/1",
                "type": "GROUP",
                "preferredMemberKey": {"id": "a@x.test"},
            }
        ],
    }
    return cloud


async def test_a_project_scan_also_reads_the_grants_above_it(tmp_path: Path) -> None:
    with await run(tmp_path, small(), "projects/3") as snap:
        policies, evidence = snap.assets("*", "IAM_POLICY")
        assert {a.name.split("com/")[1] for a in policies} == {
            "projects/3",
            "folders/2",
            "organizations/1",
        }
        assert all(e.complete for e in evidence)
        assert Hierarchy(snap).ancestors("projects/3") == (
            "projects/3",
            "folders/2",
            "organizations/1",
        )


async def test_an_unreadable_parent_leaves_a_named_gap(tmp_path: Path) -> None:
    cloud = small()

    def before(method: str, kind: str, scope: str, token: str) -> None:
        if scope == "folders/2" and method.startswith("folders."):
            raise http(403, "IAM_PERMISSION_DENIED")

    cloud.before = before
    with await run(tmp_path, cloud, "projects/3") as snap:
        gaps = [e for e in snap.evidence("*", "IAM_POLICY") if not e.complete]
        assert len(gaps) == 1 and "folders/2" in gaps[0].missing


async def test_nested_groups_that_contain_each_other_end(tmp_path: Path) -> None:
    with await run(tmp_path, small(), "organizations/1") as snap:
        found, evidence = snap.assets("cloudidentity.googleapis.com/Group", "MEMBERS")
        assert len(found) == 2 and all(e.complete for e in evidence)


async def test_a_clean_run_is_complete(tmp_path: Path) -> None:
    cloud = random_cloud(random.Random(4))
    with Snapshot.create(tmp_path / "s.sqlite", scope="organizations/1") as snap:
        end = await scan(snap, cloud, (FIREWALL,), clock=FakeClock(), call=direct_call)
        gaps = [
            snap.evidence(u.data_type, u.content)
            for u in snap.units()
            if snap.state(u) != "complete"
        ]
        assert end.complete, gaps


def test_scope_names() -> None:
    class Google:
        def call(self, api: str, method: str, **params: Any) -> dict[str, Any]:
            assert params == {"name": "projects/my-app"}
            return {"name": "projects/42"}

    assert resolve_scope(Google(), "projects/my-app") == "projects/42"
    assert resolve_scope(Google(), "organizations/7") == "organizations/7"
    for bad in ("my-app", "projects/", "billing/1"):
        with pytest.raises(ValueError, match="scope"):
            resolve_scope(Google(), bad)


def key_credentials() -> service_account.Credentials:
    return service_account.Credentials.__new__(service_account.Credentials)


def test_key_files_are_refused_unless_allowed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    creds = key_credentials()
    creds._quota_project_id = None
    creds._service_account_email = "s@p.iam.gserviceaccount.com"
    monkeypatch.setattr(auth.google.auth, "default", lambda scopes: (creds, "p"))
    with pytest.raises(auth.KeyFileRefused):
        auth.sign_in()
    assert auth.sign_in(allow_key_file=True).identity.startswith("s@p")
    key = tmp_path / "k.json"
    key.write_text(json.dumps({"type": "service_account"}), encoding="utf-8")
    monkeypatch.setattr(
        auth.service_account.Credentials, "from_service_account_info", lambda *_, **__: creds
    )
    with pytest.raises(auth.KeyFileRefused, match="--allow-key-file"):
        auth.sign_in(key_file=key)


def test_impersonation_uses_the_target_identity(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        auth.google.auth, "default", lambda scopes: (ga.AnonymousCredentials(), "p")
    )
    signed = auth.sign_in(impersonate="scanner@p.iam.gserviceaccount.com")
    assert signed.identity == "scanner@p.iam.gserviceaccount.com"
    assert type(signed.credentials).__module__.endswith("impersonated_credentials")


class Permissions:
    def __init__(self, held: list[str]) -> None:
        self.held = held

    def call(self, api: str, method: str, **params: Any) -> dict[str, Any]:
        assert method == "organizations.testIamPermissions"
        return {"permissions": [p for p in params["body"]["permissions"] if p in self.held]}


def test_doctor_names_each_missing_permission_and_its_command() -> None:
    found = diagnose(
        Permissions(["cloudasset.assets.listResource"]), "organizations/1", "user:a b@x.test"
    )
    missing = {m.permission: m for m in found.missing}
    assert "cloudasset.assets.listResource" not in missing
    assert missing["iam.denypolicies.get"].command == (
        "gcloud organizations add-iam-policy-binding 1 --member='user:a b@x.test' "
        "--role=roles/iam.denyReviewer --condition=None"
    )
    assert not found.healthy and not found.can_change_iam


def test_doctor_warns_when_the_scanner_is_too_powerful() -> None:
    found = diagnose(
        Permissions(["resourcemanager.folders.setIamPolicy"]), "organizations/1", "user:a@x"
    )
    assert found.can_change_iam == ("resourcemanager.folders.setIamPolicy",)


# --- a stop during the second look at access


def _hidden_grant() -> Any:
    """A listing that leaves out that everybody owns one of the projects."""
    from demo import ORG, bind, demo_cloud

    cloud = demo_cloud(hostile=False)
    real, hidden = cloud.call, "projects/503"

    def call(api: str, method: str, **params: Any) -> dict[str, Any]:
        answer = real(api, method, **params)
        if method == "projects.getIamPolicy" and params.get("resource") == hidden:
            return {
                **answer,
                "bindings": [*answer.get("bindings", ()), bind("roles/owner", "allUsers")],
            }
        return answer

    cloud.call = call
    return cloud, ORG


@pytest.mark.parametrize("stop_after", range(1, 7))
async def test_a_stop_never_forgets_what_the_second_look_found(
    tmp_path: Path, stop_after: int
) -> None:
    import random

    from world import FakeClock, direct_call

    from gcpguard.checks.engine import load_checks, types_to_read
    from gcpguard.model import Status
    from gcpguard.report import evaluate
    from gcpguard.scan import session
    from gcpguard.scan.engine import Outcome
    from gcpguard.scan.session import Control, scan
    from gcpguard.store import Snapshot

    types = types_to_read(load_checks().values())
    cloud, org = _hidden_grant()
    control, asked = Control(), 0
    real = session.patiently

    def counting(work: Any, stopped: Any) -> Any:
        nonlocal asked
        asked += 1
        if asked > stop_after:
            control.stopped.set()
        return real(work, stopped)

    session.patiently = counting
    try:
        with Snapshot.create(tmp_path / "s.sqlite", scope=org) as snap:
            options: dict[str, Any] = {"clock": FakeClock(), "call": direct_call}
            end = await scan(snap, cloud, types, control=control, rng=random.Random(5), **options)
            if end.outcome is Outcome.STOPPED:
                half = evaluate(snap)
                assert not half.complete
                assert not [r for r in half.results
                            if r.check_id == "identity.public_access" and r.status is Status.PASS]  # fmt: skip
                session.patiently = real
                await scan(snap, cloud, types, rng=random.Random(99), **options)
            whole = evaluate(snap)
            assert not whole.complete, "the listing is known to leave something out"
            assert not [r for r in whole.results
                        if r.check_id == "identity.public_access" and r.status is Status.PASS]  # fmt: skip
    finally:
        session.patiently = real


@pytest.mark.parametrize("seed", range(6))
async def test_a_find_in_a_large_organization_survives_a_stop(tmp_path: Path, seed: int) -> None:
    """With 60 projects the second look is a sample, and another sample would miss the find."""
    from demo import bind

    from gcpguard.report import evaluate
    from gcpguard.scan.engine import Outcome
    from gcpguard.scan.session import Control
    from gcpguard.scan.verify import SAMPLE

    org = "organizations/1"
    projects = [f"projects/{number}" for number in range(100, 160)]
    cloud = FakeCloud({org: "", **dict.fromkeys(projects, org)}, page=200)
    cloud.policies = {node: {"bindings": [bind("roles/viewer", "user:a@x.test")]}
                      for node in (org, *projects)}  # fmt: skip
    real, control = cloud.call, Control()
    asked: list[str] = []

    def call(api: str, method: str, **params: Any) -> dict[str, Any]:
        answer = real(api, method, **params)
        if not method.endswith(".getIamPolicy"):
            return answer
        asked.append(params["resource"])
        if len(asked) == 3:  # the third one hides something, and the stop comes later
            hidden.append(params["resource"])
        if len(asked) == 8 and not control.stopped.is_set():
            control.stopped.set()
        if params["resource"] in hidden:
            return {**answer, "bindings": [*answer["bindings"], bind("roles/owner", "allUsers")]}
        return answer

    hidden: list[str] = []
    cloud.call = call  # type: ignore[method-assign]
    options: dict[str, Any] = {"clock": FakeClock(), "call": direct_call}
    with Snapshot.create(tmp_path / "s.sqlite", scope=org) as snap:
        first = await scan(snap, cloud, [FIREWALL], control=control, rng=random.Random(seed),
                           **options)  # fmt: skip
        assert first.outcome is Outcome.STOPPED and len(asked) < SAMPLE and hidden
        before = set(asked)
        asked.clear()
        end = await scan(snap, cloud, [FIREWALL], rng=random.Random(seed + 100), **options)
        assert before <= set(asked), "the same sample is looked at again"
        assert not end.complete and not evaluate(snap).complete


def test_each_find_is_saved_at_once(tmp_path: Path) -> None:
    """Even when the scan never comes back to the same place."""
    from demo import bind

    from gcpguard.scan.table import IAM_POLICY
    from gcpguard.scan.verify import Stopped, verify_iam
    from gcpguard.store import Asset, Unit, UnitState

    org = "organizations/1"
    with Snapshot.create(tmp_path / "s.sqlite", scope=org) as snap:
        unit = Unit("*", IAM_POLICY, org)
        snap.add_units([unit])
        snap.begin(unit, route="inventory", read_time="")
        name = f"//cloudresourcemanager.googleapis.com/{org}"
        snap.save_page(unit, [Asset(name, "x", "", (), {"bindings": []})], next_token="")
        cloud = FakeCloud({org: ""})
        cloud.policies = {org: {"bindings": [bind("roles/owner", "allUsers")]}}
        states = []

        def patiently(work: Any) -> Any:
            answer = work()
            real_log = snap.log

            def stop(*_: Any) -> None:
                states.append(snap.state(unit))
                snap.log = real_log  # type: ignore[method-assign]
                raise Stopped

            snap.log = stop  # type: ignore[method-assign]
            return answer

        with pytest.raises(Stopped):
            verify_iam(snap, Hierarchy(snap), cloud, patiently=patiently)
        assert states == [UnitState.PARTIAL]


async def test_one_time_limit_counts_for_the_whole_scan(tmp_path: Path) -> None:
    from demo import ORG, demo_cloud
    from world import FakeClock, direct_call

    from gcpguard.checks.engine import load_checks, types_to_read
    from gcpguard.scan.engine import Outcome
    from gcpguard.scan.session import scan
    from gcpguard.store import Snapshot

    clock, cloud = FakeClock(), demo_cloud(hostile=False)
    real = cloud.call

    def slow(api: str, method: str, **params: Any) -> dict[str, Any]:
        clock.time += 1.0
        return real(api, method, **params)

    cloud.call = slow  # type: ignore[method-assign]
    began = clock.now()
    with Snapshot.create(tmp_path / "s.sqlite", scope=ORG) as snap:
        end = await scan(snap, cloud, types_to_read(load_checks().values()),
                         clock=clock, call=direct_call, max_seconds=12)  # fmt: skip
    assert end.outcome is Outcome.TIME_UP
    assert clock.now() - began < 20


async def test_a_sign_in_that_ends_in_the_second_look_is_told(tmp_path: Path) -> None:
    from demo import ORG, demo_cloud
    from errors_for_tests import http
    from world import FakeClock, direct_call

    from gcpguard.checks.engine import load_checks, types_to_read
    from gcpguard.scan import session
    from gcpguard.scan.engine import Outcome
    from gcpguard.scan.session import scan
    from gcpguard.store import Snapshot

    real = session.patiently

    def expired(work: Any, stopped: Any) -> Any:
        raise http(401)

    session.patiently = expired
    try:
        with Snapshot.create(tmp_path / "s.sqlite", scope=ORG) as snap:
            end = await scan(snap, demo_cloud(), types_to_read(load_checks().values()),
                             clock=FakeClock(), call=direct_call)  # fmt: skip
    finally:
        session.patiently = real
    assert end.outcome is Outcome.SIGN_IN_EXPIRED
