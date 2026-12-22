"""Six ways to sign in, and no secret in any of our files."""

import json
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from google.auth.exceptions import RefreshError

from gcpguard import gcloud
from gcpguard.procs import Finished
from gcpguard.scan import auth
from gcpguard.scan.auth import Way, check_file, sign_in

TOKEN = "ya29.this-is-not-a-real-token"
ROBOT = "scanner@p.iam.gserviceaccount.com"


@pytest.fixture
def tool(monkeypatch: pytest.MonkeyPatch) -> Any:
    """A gcloud that answers from memory. Any other program would be a mistake."""
    seen = SimpleNamespace(calls=[], env=[], answers={}, code=0)

    def run(args: list[str], *, timeout: float, env: dict[str, str], **_: Any) -> Finished:
        assert args[0] == "C:/gcloud.cmd"
        seen.calls.append(args[1:])
        seen.env.append(env)
        answer = seen.answers.get(" ".join(args[1:3]), "")
        return Finished(seen.code, answer, "ERROR: (gcloud.auth) Reauthentication required.\nmore")

    monkeypatch.setattr(gcloud, "run", run)
    monkeypatch.setattr(gcloud, "find", lambda: "C:/gcloud.cmd")
    return seen


def write(path: Path, data: Any) -> Path:
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


# --- gcloud's current login


def test_a_gcloud_login_gives_a_token_and_asks_again_later(tool: Any) -> None:
    tool.answers = {
        "auth print-access-token": f"{TOKEN}\n",
        "config list": '{"core": {"project": "pay"}}',
    }
    signed = sign_in(Way.GCLOUD, account="ann@x.test")
    assert (signed.identity, signed.quota_project) == ("ann@x.test", "pay")
    signed.credentials.refresh(None)
    assert signed.credentials.token == TOKEN
    assert ["auth", "print-access-token", "ann@x.test"] in tool.calls
    left = signed.credentials.expiry - datetime.now(UTC).replace(tzinfo=None)
    assert timedelta(minutes=5) < left <= timedelta(minutes=10)
    assert TOKEN not in repr(signed)


def test_an_expired_gcloud_login_saves_the_scan_instead_of_failing_it(tool: Any) -> None:
    tool.code = 1
    signed = sign_in(Way.GCLOUD, account="ann@x.test")
    with pytest.raises(RefreshError, match="Reauthentication"):
        signed.credentials.refresh(None)


def test_a_strange_account_name_never_reaches_a_command(tool: Any) -> None:
    with pytest.raises(gcloud.GcloudProblem, match="not an account"):
        gcloud.access_token("a@b.test & calc")
    assert not tool.calls


def test_accounts_are_listed_with_the_active_one_first(tool: Any) -> None:
    listed = [{"account": "a@x.test", "status": ""}, {"account": "b@x.test", "status": "ACTIVE"}]
    tool.answers = {"auth list": json.dumps(listed)}
    assert [a.email for a in gcloud.accounts()] == ["b@x.test", "a@x.test"]


def test_without_gcloud_the_person_is_told_where_to_get_it(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(gcloud, "find", lambda: "")
    with pytest.raises(gcloud.GcloudProblem, match="Install it"):
        gcloud.accounts()


# --- a browser sign-in of our own


def test_a_browser_sign_in_stays_in_its_own_folder(
    tool: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    asked: list[tuple[list[str], dict[str, str]]] = []
    folder = tmp_path / "signin" / "0123abcd"
    monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", "somewhere-else.json")

    def talk(args: list[str], env: dict[str, str]) -> int:
        asked.append((args, env))
        user = {
            "type": "authorized_user",
            "client_id": "c",
            "client_secret": "s",
            "refresh_token": "r",
        }
        write(folder / gcloud.ADC_FILE, user)
        return 0

    monkeypatch.setattr(gcloud, "_in_this_terminal", talk)
    gcloud.login(folder)
    args, env = asked[0]
    assert env["CLOUDSDK_CONFIG"] == str(folder)
    assert "GOOGLE_APPLICATION_CREDENTIALS" not in env
    assert "--disable-quota-project" in args
    signed = sign_in(Way.BROWSER, folder=folder, account="ann@x.test")
    assert signed.identity == "ann@x.test"
    assert signed.credentials.scopes is None, "asking for more than was granted breaks the sign-in"
    assert signed.for_prowler() == (
        {"GOOGLE_APPLICATION_CREDENTIALS": str(folder / gcloud.ADC_FILE)},
        "",
    )
    assert gcloud.logout(folder) and not folder.exists()
    assert tool.calls[-1][:3] == ["auth", "application-default", "revoke"]
    assert tool.env[-1]["CLOUDSDK_CONFIG"] == str(folder)


def test_an_unfinished_sign_in_is_said_so(
    tool: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(gcloud, "_in_this_terminal", lambda args, env: 1)
    with pytest.raises(gcloud.GcloudProblem, match="not finished"):
        gcloud.login(tmp_path / "x")
    with pytest.raises(ValueError, match="not signed in yet"):
        sign_in(Way.BROWSER, folder=tmp_path / "x")


@pytest.mark.skipif(sys.platform != "win32", reason="gcloud is a batch file only on Windows")
def test_a_path_that_a_batch_file_would_misread_is_refused(tool: Any) -> None:
    with pytest.raises(gcloud.GcloudProblem, match="misreads"):
        gcloud.login_command(Path("C:/a&calc/client.json"))


# --- files


KEY = {"type": "service_account", "client_email": ROBOT, "project_id": "p"}
WORK = {
    "type": "external_account", "audience": "//iam.googleapis.com/x",
    "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
    "token_url": "https://sts.googleapis.com/v1/token",
    "credential_source": {"url": "https://login.company.test/token"},
}  # fmt: skip


@pytest.mark.parametrize(
    ("way", "data", "words"),
    [
        (Way.OAUTH_APP, {"web": {"client_id": "x"}}, "web app"),
        (Way.OAUTH_APP, KEY, "desktop app"),
        (Way.KEY_FILE, WORK, "not a service account key"),
        (Way.WORKLOAD, KEY, "not a workload identity"),
        (Way.WORKLOAD, {**WORK, "credential_source": {"executable": {"command": "calc"}}}, "program"),
        (Way.WORKLOAD, {**WORK, "token_url": "https://sts.googleapis.com.evil.test/x"}, "refused"),
        (Way.WORKLOAD, {**WORK, "token_url": "http://sts.googleapis.com/x"}, "refused"),
        (Way.WORKLOAD, {**WORK, "service_account_impersonation_url": "https://evil.test"}, "refused"),
        (Way.WORKLOAD, {**WORK, "token_url": "https://evil.test\\@sts.googleapis.com/x"}, "refused"),
        (Way.WORKLOAD, {**WORK, "token_url": "https://evil.test@sts.googleapis.com/x"}, "refused"),
        (Way.WORKLOAD, {**WORK, "token_url": "https://sts.googleapis.com:444/x"}, "refused"),
        (Way.WORKLOAD, {**WORK, "token_url": "https://sts.googleapis.com/x\n@evil.test"}, "refused"),
        (Way.WORKLOAD, {**WORK, "credential_source": "x"}, "damaged"),
        (Way.WORKLOAD, [], "not a sign-in file"),
    ],
)  # fmt: skip
def test_a_file_of_the_wrong_kind_is_refused(
    tmp_path: Path, way: Way, data: Any, words: str
) -> None:
    with pytest.raises(ValueError, match=words):
        check_file(way, write(tmp_path / "f.json", data))


def test_a_workload_file_shows_whom_it_contacts(tmp_path: Path) -> None:
    assert check_file(Way.WORKLOAD, write(tmp_path / "f.json", WORK)) == (
        "This file contacts https://login.company.test/token",
    )


def test_a_client_file_is_accepted_without_showing_its_secret(tmp_path: Path) -> None:
    data = {"installed": {"client_id": "id.apps", "client_secret": "hunter2"}}
    assert check_file(Way.OAUTH_APP, write(tmp_path / "f.json", data)) == ("client id.apps",)


def test_a_damaged_file_does_not_show_its_content(tmp_path: Path) -> None:
    path = tmp_path / "f.json"
    path.write_text('{"private_key": "hunter2"', encoding="utf-8")
    with pytest.raises(ValueError, match="cannot be read") as caught:
        check_file(Way.KEY_FILE, path)
    assert "hunter2" not in str(caught.value)


# --- acting as a service account


def test_prowler_gets_a_token_that_already_belongs_to_the_account(
    tool: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With a token Prowler ignores its option for impersonation, and would scan as the person."""
    signed = sign_in(Way.GCLOUD, account="ann@x.test", impersonate=ROBOT)

    def refresh(_: Any) -> None:
        signed.credentials.token = "token-of-the-account"

    monkeypatch.setattr(signed.credentials, "refresh", refresh)
    assert signed.for_prowler() == ({"CLOUDSDK_AUTH_ACCESS_TOKEN": "token-of-the-account"}, "")


def test_with_a_file_prowler_impersonates_by_itself(tmp_path: Path) -> None:
    signed = auth.SignIn(None, "", ROBOT, Way.BROWSER, ROBOT, tmp_path / "adc.json")
    environment, account = signed.for_prowler()
    assert account == ROBOT and list(environment) == ["GOOGLE_APPLICATION_CREDENTIALS"]


@pytest.mark.parametrize("name", ["ann@x.test", "x --evil@p.iam.gserviceaccount.com", "a@b"])
def test_only_service_accounts_can_be_impersonated(name: str) -> None:
    with pytest.raises(ValueError, match="service account"):
        sign_in(Way.GCLOUD, impersonate=name)
