import random
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from demo import ORG, demo_cloud
from errors_for_tests import http
from google.auth.exceptions import RefreshError
from typer.testing import CliRunner
from world import FakeClock, direct_call

from gcpguard import app as controller
from gcpguard.cli import app
from gcpguard.scan.auth import SignIn


class Desk:
    """A command line with an invented cloud behind it."""

    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.cloud: Any = demo_cloud()
        self.now = datetime(2027, 1, 10, 9, 0, tzinfo=UTC)
        self.out = tmp_path / "reports"
        monkeypatch.setenv("GCPGUARD_HOME", str(tmp_path / "home"))
        monkeypatch.setattr(
            controller,
            "connect",
            lambda _: (self.cloud, SignIn(None, "", "your own Google account")),
        )
        monkeypatch.setattr(controller, "clock", self._tick)
        original = (
            controller.ScanRun.__post_init__
            if hasattr(controller.ScanRun, "__post_init__")
            else None
        )
        assert original is None
        real = controller.ScanRun.run

        async def run(this: controller.ScanRun) -> controller.Finished:
            this.engine_options = {
                "clock": FakeClock(),
                "call": direct_call,
                "rng": random.Random(1),
            }
            return await real(this)

        monkeypatch.setattr(controller.ScanRun, "run", run)

    def _tick(self) -> datetime:
        self.now += timedelta(seconds=1)
        return self.now

    def __call__(self, *args: str, code: int | None = None) -> str:
        done = CliRunner().invoke(app, list(args))
        if code is not None:
            assert done.exit_code == code, (done.output, done.exception)
        return done.output

    def scan(self, *more: str, code: int) -> str:
        return self(
            "scan", "--scope", ORG, "--no-prowler", "--out", str(self.out), *more, code=code
        )


@pytest.fixture
def desk(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Desk:
    return Desk(tmp_path, monkeypatch)


def test_a_scan_ends_with_a_verdict_and_a_saved_report(desk: Desk) -> None:
    text = desk.scan("--label", "Example", code=1)
    assert "whole organization can be taken over" in text
    folder = Path(re.search(r"Report saved: (.+)", text)[1])  # type: ignore[index]
    assert folder.parent == desk.out and (folder / "report.pdf").exists()
    assert "[@click" not in text.split("Report saved")[1]


def test_expired_sign_in_saves_and_names_the_resume_command(desk: Desk) -> None:
    calls = 0

    def before(*_: str) -> None:
        nonlocal calls
        calls += 1
        if calls == 20:
            raise RefreshError("expired")

    desk.cloud.before = before
    text = desk.scan(code=3)
    name = re.search(r"gcpguard scan --resume (\S+)", text)[1]  # type: ignore[index]
    assert not desk.out.exists()
    again = desk("scan", "--resume", name, "--no-prowler", "--out", str(desk.out), code=1)
    assert "Report saved" in again
    assert desk("scan", "--resume", "latest", "--no-prowler", "--no-export", code=1)


def test_eval_diff_export_and_purge_need_no_network(desk: Desk) -> None:
    desk.scan(code=1)
    desk.cloud = demo_cloud(fixed=True)
    desk.scan(code=1)
    desk.cloud = None
    assert "proven safe" in desk("eval", code=1)
    text = desk("diff", code=0)
    assert "New: 0" in text and "Fixed: 0" not in text and "Lost from view, not fixed: 0" in text
    assert "Report saved" in desk("export", "--out", str(desk.out / "again"), code=0)
    assert "Deleted 0" in desk("purge", "--older-than", "30", "--yes", code=0)
    assert "Deleted 2" in desk("purge", "--yes", code=0)
    assert "no scan yet" in desk("eval", code=3)
    assert list(desk.out.iterdir())


def test_incomplete_data_without_failures_is_exit_code_2(desk: Desk) -> None:
    from fakecloud import FakeCloud

    cloud = FakeCloud({ORG: ""})
    cloud.policies = {ORG: {"bindings": [{"role": "roles/viewer", "members": ["user:a@x.test"]}]}}
    cloud.roles = [{"name": "roles/viewer", "includedPermissions": []}]

    def before(method: str, kind: str, scope: str, token: str) -> None:
        if "/" in kind and "Policy" not in kind and "HIERARCHY" not in kind:
            raise http(403, "SECURITY_POLICY_VIOLATED")
        if "orgpolicy" in kind or "LogSink" in kind:
            raise http(403, "SECURITY_POLICY_VIOLATED")

    cloud.before = before
    desk.cloud = cloud
    text = desk.scan(code=2)
    assert "could not be given" in text


def test_mistakes_are_one_sentence_and_exit_code_3(desk: Desk, tmp_path: Path) -> None:
    assert "--scope" in desk("scan", code=3)
    assert "looks like organizations/123" in desk("scan", "--scope", "my-project", code=3)
    rules = tmp_path / "rules.yaml"
    rules.write_text("rules:\n  - nam: x\n", encoding="utf-8")
    text = desk.scan("--rules", str(rules), code=3)
    assert "line 2" in text and "Traceback" not in text
    logo = tmp_path / "logo.png"
    logo.write_bytes(b"II*\x00 a TIFF with another name")
    assert "not a PNG" in desk.scan("--logo", str(logo), code=3)
    assert "35" in desk("since", "90d", code=3)
    assert "no scan called" in desk("eval", "--scan", "20200101-000000", code=3)
    assert "not the name" in desk("eval", "--scan", "../../etc", code=3)


def test_doctor_prints_commands_that_can_be_copied(desk: Desk) -> None:
    class Weak:
        def call(self, api: str, method: str, **params: Any) -> dict[str, Any]:
            return {"permissions": ["resourcemanager.folders.setIamPolicy"]}

    desk.cloud = Weak()
    text = desk("doctor", "--scope", ORG, code=2)
    assert "gcloud organizations add-iam-policy-binding 100200300" in text
    assert "may change who has access" in text


def test_since_lists_changes_of_the_scanned_nodes(desk: Desk) -> None:
    desk.scan(code=1)

    class History:
        def call(self, api: str, method: str, **params: Any) -> dict[str, Any]:
            assert params["parent"] == ORG and len(params["assetNames"]) >= 6
            policy = {"bindings": [{"role": "roles/owner", "members": ["user:eve@x.test"]}]}
            name = params["assetNames"][0]
            return {"assets": [{"window": {"startTime": "2027-01-09T00:00:00Z"}, "priorAssetState": "DOES_NOT_EXIST",
                                "asset": {"name": name, "iamPolicy": policy}}]}  # fmt: skip

    desk.cloud = History()
    text = desk("since", "30d", code=0)
    assert "added" in text and "user:eve@x.test" in text


# --- found by the second independent review


def test_wrong_use_is_a_tool_problem_and_not_an_incomplete_scan(desk: Desk) -> None:
    desk("scan", "--max-minutes", "abc", code=3)
    desk("eval", "--logo", "missing.png", code=3)
    desk("eval", "--no-such-option", code=3)
    desk("no-such-command", code=3)


def test_a_surprise_inside_the_tool_never_looks_like_findings(
    desk: Desk, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*_: Any, **__: Any) -> None:
        raise KeyError("x")

    desk.scan(code=1)
    monkeypatch.setattr("gcpguard.report.evaluate", broken)
    monkeypatch.setattr("gcpguard.app.evaluate", broken, raising=False)
    assert "report it" in desk("eval", code=3)


def test_a_named_file_must_exist(desk: Desk, tmp_path: Path) -> None:
    desk.scan(code=1)
    for option in ("--rules", "--exceptions"):
        text = desk("eval", option, str(tmp_path / "typo.yaml"), code=3)
        assert "typo.yaml" in text


def test_resume_refuses_the_scan_of_another_scope(desk: Desk) -> None:
    desk.scan(code=1)
    text = desk("scan", "--scope", "folders/77", "--no-prowler", "--resume", "latest", code=3)
    assert ORG in text and "folders/77" in text


def test_diff_knows_the_accepted_risks(desk: Desk, tmp_path: Path) -> None:
    desk.scan(code=1)
    desk.cloud = demo_cloud()
    desk.scan(code=1)
    plain = desk("diff", code=0)
    assert "New: 0" in plain
    mistake = tmp_path / "e.yaml"
    mistake.write_text("exceptions: [{check: x}]\n", encoding="utf-8")
    assert "line" in desk("diff", "--exceptions", str(mistake), code=3)


def test_a_saved_connection_brings_everything(desk: Desk) -> None:
    from gcpguard.connections import Connection, ConnectionFile

    ConnectionFile().save(Connection("Shop", ORG, prowler=False, label="Example", out=desk.out))
    text = desk("scan", "--connection", "Shop", code=1)
    assert str(desk.out) in text
    assert "already says" in desk("scan", "--connection", "Shop", "--scope", ORG, code=3)
    assert "Known: Shop" in desk("scan", "--connection", "Shpo", code=3)


def test_options_beside_a_connection_count(desk: Desk) -> None:
    from gcpguard.connections import Connection, ConnectionFile

    ConnectionFile().save(Connection("Shop", ORG, prowler=True, label="Old", out=desk.out))
    text = desk("scan", "--connection", "Shop", "--no-prowler", "--label", "New", code=1)
    folder = Path(re.search(r"Report saved: (.+)", text)[1])  # type: ignore[index]
    page = (folder / "report.html").read_text(encoding="utf-8")
    assert "New" in page and "--no-prowler was given" in page
