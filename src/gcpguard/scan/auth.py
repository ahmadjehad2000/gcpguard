"""Sign in with what Google calls Application Default Credentials. Key files are refused."""

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import google.auth
from google.auth import impersonated_credentials
from google.oauth2 import service_account

SCOPES = (
    "https://www.googleapis.com/auth/cloud-platform",
    "https://www.googleapis.com/auth/cloud-identity.groups.readonly",
)


class KeyFileRefused(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class SignIn:
    credentials: Any
    quota_project: str
    identity: str


def sign_in(
    *, impersonate: str = "", allow_key_file: bool = False, key_file: Path | None = None
) -> SignIn:
    if key_file is not None:
        if not allow_key_file:
            raise KeyFileRefused("--key-file also needs --allow-key-file")
        base, project = google.auth.load_credentials_from_file(  # type: ignore[no-untyped-call]
            str(key_file), scopes=SCOPES
        )
    else:
        base, project = google.auth.default(scopes=SCOPES)
    if isinstance(base, service_account.Credentials) and not allow_key_file:
        raise KeyFileRefused(
            "the environment points to a service account key file. Keys leak and never expire. "
            "Use 'gcloud auth application-default login' with --impersonate, "
            "or repeat with --allow-key-file"
        )
    quota = str(getattr(base, "quota_project_id", None) or project or "")
    identity = str(getattr(base, "service_account_email", "") or "your own Google account")
    if impersonate:
        base = impersonated_credentials.Credentials(  # type: ignore[no-untyped-call]
            source_credentials=base, target_principal=impersonate, target_scopes=list(SCOPES)
        )
        identity = impersonate
    return SignIn(base, quota, identity)
