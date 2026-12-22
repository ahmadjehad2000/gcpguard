"""Every way to sign in. Nothing in here can do more than read, and no secret is ever stored."""

import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any

import google.auth
from google.auth import impersonated_credentials
from google.auth.exceptions import RefreshError
from google.auth.transport.requests import Request
from google.oauth2 import credentials as user_credentials
from google.oauth2 import service_account

from gcpguard import gcloud

# Google accepts this one for every reading method that gcpguard uses, also for groups.
SCOPES = ("https://www.googleapis.com/auth/cloud-platform",)
_ACCOUNT = re.compile(r"^[a-z0-9.-]+@[a-z0-9.-]+\.gserviceaccount\.com$")
# The whole address, and not only what one reader takes for its host: other programs read the
# same text differently, for example when it contains a backslash or a second @.
_GOOGLE = re.compile(r"^https://(?:[a-z0-9-]+\.)*googleapis\.com(?:/[A-Za-z0-9._~:@%/-]*)?$")
_RENEW = timedelta(minutes=10)  # ask gcloud again this often; it renews the token itself


class KeyFileRefused(RuntimeError):
    pass


class Way(StrEnum):
    DEFAULT = "default"  # what Google calls Application Default Credentials
    GCLOUD = "gcloud"  # the person who is signed in to gcloud
    BROWSER = "browser"  # a sign-in of its own, made with gcloud's browser page
    OAUTH_APP = "oauth-app"  # the same, with a client file of the person's company
    KEY_FILE = "key-file"  # a service account key
    WORKLOAD = "workload-identity"  # a file that says how to sign in through another system


WORDS = {
    Way.DEFAULT: "the default sign-in of this computer",
    Way.GCLOUD: "your current gcloud login",
    Way.BROWSER: "a browser sign-in",
    Way.OAUTH_APP: "a browser sign-in with your own OAuth app",
    Way.KEY_FILE: "a service account key file",
    Way.WORKLOAD: "a workload identity file",
}
NEEDS_FILE = (Way.OAUTH_APP, Way.KEY_FILE, Way.WORKLOAD)


@dataclass(frozen=True, slots=True)
class SignIn:
    credentials: Any
    quota_project: str
    identity: str
    way: Way = Way.DEFAULT
    impersonate: str = ""
    file: Path | None = field(default=None)  # what Prowler can sign in with, too
    notes: tuple[str, ...] = ()  # what the person should know about the file

    def for_prowler(self) -> tuple[dict[str, str], str]:
        """Prowler's environment, and the account that it must impersonate by itself.

        With a token Prowler ignores impersonation, so the token already belongs to the account.
        """
        if self.way is Way.GCLOUD:
            if not self.credentials.valid or self._ends_soon():
                self.credentials.refresh(Request())
            return {"CLOUDSDK_AUTH_ACCESS_TOKEN": str(self.credentials.token)}, ""
        if self.file is not None:
            return {"GOOGLE_APPLICATION_CREDENTIALS": str(self.file)}, self.impersonate
        return {}, self.impersonate

    def _ends_soon(self) -> bool:
        end = self.credentials.expiry
        return end is not None and end - datetime.now(UTC).replace(tzinfo=None) < timedelta(
            minutes=30
        )


def _read(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise ValueError(f"{path} cannot be read as a JSON file") from None
    if not isinstance(data, dict):
        raise ValueError(f"{path} is not a sign-in file")
    return data


def check_file(way: Way, path: Path) -> tuple[str, ...]:
    """Refuse a file of the wrong kind. Returns what the person should know about it."""
    data = _read(path)
    kind = data.get("type")
    if way is Way.OAUTH_APP:
        app = data.get("installed")
        if not isinstance(app, dict) or not app.get("client_id"):
            hint = " It belongs to a web app." if "web" in data else ""
            raise ValueError(f"{path} is not the client file of a desktop app.{hint}")
        return (f"client {app['client_id']}",)
    if way is Way.KEY_FILE:
        if kind != "service_account":
            raise ValueError(f"{path} is not a service account key")
        return (str(data.get("client_email", "")),)
    if kind not in ("external_account", "external_account_authorized_user"):
        raise ValueError(f"{path} is not a workload identity file")
    return tuple(f"This file contacts {address}" for address in _addresses(path, data))


def _addresses(path: Path, data: dict[str, Any]) -> list[str]:
    source = data.get("credential_source") or {}
    if not isinstance(source, dict):
        raise ValueError(f"{path} is damaged: credential_source has the wrong form")
    if "executable" in source:
        raise ValueError(f"{path} wants to start a program, which gcpguard does not allow")
    for key in ("token_url", "service_account_impersonation_url", "token_info_url", "revoke_url"):
        if not (address := data.get(key)):
            continue
        if not _GOOGLE.match(str(address)):
            raise ValueError(f"{path}: {key} does not point to Google, so the file is refused")
    # Shown in full, so that nobody has to guess which part of it is the host.
    return sorted({str(v)[:200] for k, v in source.items() if "url" in k and v})


def _from_gcloud(account: str) -> user_credentials.Credentials:
    def renew(_: Any, scopes: Any) -> tuple[str, datetime]:
        try:
            token = gcloud.access_token(account)
        except gcloud.GcloudProblem as problem:
            # The scan treats this like every other expired sign-in: save, stop, continue later.
            raise RefreshError(str(problem)) from None  # type: ignore[no-untyped-call]
        return token, datetime.now(UTC).replace(tzinfo=None) + _RENEW

    return user_credentials.Credentials(  # type: ignore[no-untyped-call]
        token=None, refresh_handler=renew, scopes=list(SCOPES)
    )


def sign_in(
    way: Way | None = None,
    *,
    impersonate: str = "",
    allow_key_file: bool = False,
    key_file: Path | None = None,
    account: str = "",
    folder: Path | None = None,
    quota_project: str = "",
) -> SignIn:
    """key_file is any sign-in file. folder is where a browser sign-in of gcpguard is kept."""
    if impersonate and not _ACCOUNT.match(impersonate):
        raise ValueError(f"{impersonate} is not the address of a service account")
    if way is None:
        way = _way_of(key_file) if key_file is not None else Way.DEFAULT
    base, project, identity, file = _base(way, key_file, account, folder)
    if isinstance(base, service_account.Credentials) and not allow_key_file:
        if way is Way.KEY_FILE:
            raise KeyFileRefused("--key-file also needs --allow-key-file")
        raise KeyFileRefused(
            "the environment points to a service account key file. Keys leak and never expire. "
            "Use 'gcloud auth application-default login' with --impersonate, "
            "or repeat with --allow-key-file"
        )
    quota = quota_project or str(getattr(base, "quota_project_id", None) or project or "")
    if impersonate:
        base = impersonated_credentials.Credentials(  # type: ignore[no-untyped-call]
            source_credentials=base, target_principal=impersonate, target_scopes=list(SCOPES)
        )
        identity = impersonate
    notes = check_file(way, file) if way is Way.WORKLOAD and file else ()
    return SignIn(base, quota, identity, way, impersonate, file, notes)


def _way_of(path: Path) -> Way:
    return Way.KEY_FILE if _read(path).get("type") == "service_account" else Way.WORKLOAD


def _base(
    way: Way, path: Path | None, account: str, folder: Path | None
) -> tuple[Any, str, str, Path | None]:
    """Credentials, the project they belong to, whose they are, and their file."""
    nobody = "your own Google account"
    if way is Way.GCLOUD:
        return _from_gcloud(account), gcloud.quota_project(), account or nobody, None
    if way in (Way.BROWSER, Way.OAUTH_APP):
        file = (folder or Path()) / gcloud.ADC_FILE
        if folder is None or not file.exists():
            raise ValueError("this connection is not signed in yet")
        found = user_credentials.Credentials.from_authorized_user_file(  # type: ignore[no-untyped-call]
            str(file)
        )
        return found, "", account or nobody, file
    if way is Way.DEFAULT:
        found, project = google.auth.default(scopes=SCOPES)
        owner = str(getattr(found, "service_account_email", "") or nobody)
        return found, str(project or ""), owner, None
    if path is None:
        raise ValueError(f"{WORDS[way]} needs a file")
    check_file(way, path)
    data = _read(path)
    if way is Way.KEY_FILE:
        key = service_account.Credentials.from_service_account_info(  # type: ignore[no-untyped-call]
            data, scopes=list(SCOPES)
        )
        return key, str(data.get("project_id", "")), str(key.service_account_email), path
    found, project = google.auth.load_credentials_from_dict(  # type: ignore[no-untyped-call]
        data, scopes=list(SCOPES)
    )
    owner = str(getattr(found, "service_account_email", "") or "a workload identity")
    return found, str(project or ""), owner, path
