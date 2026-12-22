"""The few things that gcpguard asks Google's own command line tool for: signing in and tokens.

A browser sign-in is kept in a folder of gcpguard. The person's own gcloud never changes.
"""

import json
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from gcpguard.private import make_private_dir
from gcpguard.procs import find_program, run

ADC_FILE = "application_default_credentials.json"
_ACCOUNT = re.compile(r"^[\w.+'-]+@[\w.-]+$")
# gcloud is a batch file on Windows, where these characters would start something else.
_UNSAFE_IN_BATCH = re.compile(r'[%&|<>^"!\r\n]')
_SECONDS = 60


class GcloudProblem(RuntimeError):
    """gcloud is missing, or it could not do what was asked. The text is for the person."""


@dataclass(frozen=True, slots=True)
class Account:
    email: str
    active: bool


def find() -> str:
    """The full path of gcloud, or an empty text."""
    if found := find_program("gcloud"):
        return found
    if sys.platform == "win32":
        for base in ("LOCALAPPDATA", "ProgramFiles", "ProgramFiles(x86)"):
            path = Path(
                os.environ.get(base, "C:/"), "Google/Cloud SDK/google-cloud-sdk/bin/gcloud.cmd"
            )
            if path.exists():
                return str(path)
    return ""


def _program() -> str:
    if program := find():
        return program
    raise GcloudProblem("gcloud was not found. Install it from cloud.google.com/sdk/docs/install")


def _plain_environment() -> dict[str, str]:
    """Without settings that would make gcloud answer for somebody else than we ask for."""
    return {k: v for k, v in os.environ.items() if not k.upper().startswith("CLOUDSDK_AUTH_")}


def _ask(*args: str) -> str:
    env = {**_plain_environment(), "CLOUDSDK_CORE_DISABLE_PROMPTS": "1"}
    done = run([_program(), *args], timeout=_SECONDS, env=env)
    if done.timed_out:
        raise GcloudProblem("gcloud did not answer in time")
    if done.returncode != 0:
        # Its words may contain names, but never a token. The last line says what is wrong.
        lines = [line.strip() for line in done.stderr.splitlines() if line.strip()]
        raise GcloudProblem(f"gcloud: {lines[0][:200] if lines else 'it failed without a word'}")
    return done.stdout


def accounts() -> list[Account]:
    """Everybody who is signed in to gcloud on this computer."""
    try:
        found = json.loads(_ask("auth", "list", "--format=json"))
    except ValueError:
        raise GcloudProblem("gcloud gave an answer that cannot be read") from None
    listed = [Account(str(a.get("account", "")), a.get("status") == "ACTIVE") for a in found]
    return sorted((a for a in listed if a.email), key=lambda a: (not a.active, a.email))


def quota_project() -> str:
    """The project that gcloud lets pay for requests, if one is chosen."""
    try:
        config = json.loads(_ask("config", "list", "--format=json"))
    except (GcloudProblem, ValueError):
        return ""
    billing = config.get("billing", {}).get("quota_project", "")
    if billing and billing not in ("CURRENT_PROJECT", "LEGACY"):
        return str(billing)
    return str(config.get("core", {}).get("project", ""))


def access_token(account: str) -> str:
    """A token that works for up to an hour. It is never written anywhere."""
    if account and not _ACCOUNT.match(account):
        raise GcloudProblem(f"{account!r} is not an account name")
    token = _ask("auth", "print-access-token", *([account] if account else [])).strip()
    if not token or any(c.isspace() for c in token):
        raise GcloudProblem("gcloud gave no token. Sign in again: gcloud auth login")
    return token


def _own(folder: Path) -> dict[str, str]:
    """An environment in which gcloud keeps everything in this folder."""
    env = _plain_environment()
    env.pop("GOOGLE_APPLICATION_CREDENTIALS", None)
    return {**env, "CLOUDSDK_CONFIG": str(folder)}


def login_command(client_file: Path | None = None) -> list[str]:
    args = [_program(), "auth", "application-default", "login", "--disable-quota-project"]
    if client_file is not None:
        if sys.platform == "win32" and _UNSAFE_IN_BATCH.search(str(client_file)):
            raise GcloudProblem("the path of the client file has a character that gcloud misreads")
        args.append(f"--client-id-file={client_file}")
    return args


def _in_this_terminal(args: Sequence[str], env: Mapping[str, str]) -> int:
    return subprocess.run(args, env=env, check=False).returncode  # noqa: S603 - argument list


def login(folder: Path, client_file: Path | None = None) -> None:
    """Let gcloud talk to the person and the browser. gcpguard sees no password and no code."""
    args = login_command(client_file)
    make_private_dir(folder)
    code = _in_this_terminal(args, _own(folder))
    if code != 0 or not (folder / ADC_FILE).exists():
        raise GcloudProblem("the sign-in was not finished")


def renew(account: str) -> None:
    """Sign in to gcloud again. The person's active account stays the one it was."""
    if account and not _ACCOUNT.match(account):
        raise GcloudProblem(f"{account!r} is not an account name")
    more = [account, "--no-activate"] if account else []
    if _in_this_terminal([_program(), "auth", "login", *more], _plain_environment()) != 0:
        raise GcloudProblem("the sign-in was not finished")


def logout(folder: Path) -> bool:
    """Make the sign-in worthless at Google and delete it here. False when Google was not told."""
    told = False
    if (folder / ADC_FILE).exists() and (program := find()):
        done = run(
            [program, "auth", "application-default", "revoke", "--quiet"],
            timeout=_SECONDS, env=_own(folder),
        )  # fmt: skip
        told = done.returncode == 0
    if folder.exists():
        shutil.rmtree(folder)
    return told
