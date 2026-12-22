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
