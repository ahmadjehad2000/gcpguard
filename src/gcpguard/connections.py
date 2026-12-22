"""Saved connections: how to sign in, what to scan, and with which options. Never a secret."""

import math
import re
import secrets
import time
from collections.abc import Iterable
from dataclasses import dataclass, fields, replace
from pathlib import Path
from typing import Any

import yaml

from gcpguard.app import Options
from gcpguard.library import config_file, home
from gcpguard.private import make_private_dir, make_private_file
from gcpguard.review.lines import Entry, FileMistake, mistake, only_keys, read_entries
from gcpguard.scan.auth import NEEDS_FILE, Way

_ID = re.compile(r"^[0-9a-f]{8}$")
_SCOPE = re.compile(r"^(?:organizations/\d+|folders/\d+|projects/[a-z0-9:.-]+)$")
_HEADER = (
    "# Written by gcpguard. It holds no password, key or token, only where to find a sign-in.\n"
)
_PATHS = ("file", "logo", "out", "rules", "exceptions")
_TEXTS = ("name", "id", "sign_in", "account", "impersonate", "scope", "pays", "label")
_SWITCHES = ("key_accepted", "prowler")


def new_id() -> str:
    return secrets.token_hex(4)


@dataclass(frozen=True, slots=True)
class Connection:
    name: str
    scope: str = ""
    sign_in: Way = Way.GCLOUD
    account: str = ""
    file: Path | None = None  # an OAuth client, a key or a workload identity file
    key_accepted: bool = False  # the person has read the warning about keys
    impersonate: str = ""
    pays: str = ""  # the project whose quota is used
    prowler: bool = True
    max_minutes: float | None = None
    own_domains: tuple[str, ...] = ()
    label: str = ""
    logo: Path | None = None
    out: Path | None = None
    rules: Path | None = None
    exceptions: Path | None = None
    id: str = ""

    @property
    def folder(self) -> Path:
        """Where a browser sign-in of this connection is kept."""
        if not _ID.match(self.id):
            raise ValueError("this connection has no valid id")
        return home() / "signin" / self.id

    def options(self) -> Options:
        """The same settings, as the scan wants them."""
        return Options(
            scope=self.scope, impersonate=self.impersonate, allow_key_file=self.key_accepted,
            key_file=self.file if self.sign_in is not Way.OAUTH_APP else None,
            max_minutes=self.max_minutes, prowler=self.prowler, own_domains=self.own_domains,
            rules=self.rules, exceptions=self.exceptions, label=self.label, logo=self.logo,
            out=self.out, way=self.sign_in, account=self.account, pays=self.pays,
            folder=self.folder if self.sign_in in (Way.BROWSER, Way.OAUTH_APP) else None,
            connection=self.name,
        )  # fmt: skip


def problem_with(connection: Connection) -> str:
    """What the person has to correct before this can be saved, or an empty text."""
    if not connection.name.strip():
        return "Give the connection a name."
    if not _SCOPE.match(connection.scope):
        return "A scope looks like organizations/123, folders/123 or projects/my-project."
    if connection.sign_in in NEEDS_FILE and connection.file is None:
        return "This way to sign in needs a file."
    if connection.sign_in is Way.KEY_FILE and not connection.key_accepted:
        return "A key file needs your confirmation."
    limit = connection.max_minutes
    if limit is not None and not (math.isfinite(limit) and 0.1 <= limit <= 100_000):
        return "The time limit must be a number of minutes from 0.1 to 100000."
    return ""


class ConnectionFile:
    def __init__(self, path: Path | None = None) -> None:
        self.path = path or config_file("connections.yaml")

    def read(self) -> list[Connection]:
        found: list[Connection] = []
        for entry in read_entries(self.path, "connections"):
            one = self._parse(entry)
            for other in found:
                if one.name == other.name or one.id == other.id:
                    raise mistake(self.path, entry.line, f"{one.name} is there twice")
            found.append(one)
        return found

    def _parse(self, entry: Entry) -> Connection:
        only_keys(self.path, entry, {f.name for f in fields(Connection)})
        values: dict[str, Any] = {}
        for key, value in entry.items():
            line = entry.lines[key]
            if key in _SWITCHES:
                good: bool = isinstance(value, bool)
            elif key == "max_minutes":
                good = value is None or (isinstance(value, int | float) and value > 0)
            elif key == "own_domains":
                good = isinstance(value, list) and all(isinstance(v, str) for v in value)
                value = tuple(value) if good else value
            else:
                good = isinstance(value, str) or (key in _PATHS and value is None)
                value = Path(value) if good and key in _PATHS and value else value
            if not good:
                raise mistake(self.path, line, f"{key} has a value that does not fit")
            values[key] = value
        try:
            values["sign_in"] = Way(values.get("sign_in", Way.GCLOUD))
        except ValueError:
            ways = ", ".join(Way)
            raise mistake(self.path, entry.lines["sign_in"], f"sign_in is one of: {ways}") from None
        if not _ID.match(str(values.get("id", ""))):
            raise mistake(self.path, entry.line, "id must have 8 characters from 0-9 and a-f")
        one = Connection(**{"name": "", **values})
        if problem := problem_with(one):
            raise mistake(self.path, entry.line, problem)
        return one

    def save(self, connection: Connection, *, instead_of: str = "") -> Connection:
        """Add it, or replace the one with the same id, or with the id given. Returns it."""
        one = connection if connection.id else replace(connection, id=new_id())
        if problem := problem_with(one):
            raise FileMistake(problem)
        known = self.read()
        old = instead_of or one.id
        if any(other.name == one.name and other.id != old for other in known):
            raise FileMistake(f"There already is a connection called {one.name}.")
        kept = [one if other.id == old else other for other in known]
        self._write(kept if one in kept else [*kept, one])
        return one

    def delete(self, connection: Connection) -> None:
        self._write([other for other in self.read() if other.id != connection.id])

    def forgotten_sign_ins(self) -> list[Path]:
        """Browser sign-ins that no connection uses, for example after a crash."""
        folder, used = home() / "signin", {one.id for one in self.read()}
        if not folder.exists():
            return []
        old = time.time() - 3600  # another gcpguard may be setting one up right now
        return [
            f for f in folder.iterdir()
            if _ID.match(f.name) and f.name not in used and f.stat().st_mtime < old
        ]  # fmt: skip

    def find(self, name: str) -> Connection:
        known = self.read()
        for one in known:
            if one.name == name:
                return one
        names = ", ".join(c.name for c in known) or "none"
        raise FileMistake(f"there is no connection called {name}. Known: {names}")

    def _write(self, connections: Iterable[Connection]) -> None:
        rows = [_plain(one) for one in connections]
        text = yaml.safe_dump(
            {"connections": rows}, allow_unicode=True, sort_keys=False, width=1000
        )
        if not self.path.parent.exists():
            make_private_dir(self.path.parent)
        draft = self.path.with_name(self.path.name + ".new")
        make_private_file(draft)
        draft.write_text(_HEADER + text, encoding="utf-8", newline="\n")
        Path(draft).replace(self.path)


def _plain(one: Connection) -> dict[str, Any]:
    empty = Connection("")
    row: dict[str, Any] = {"name": one.name, "id": one.id}
    for item in fields(Connection):
        value = getattr(one, item.name)
        if item.name in row or (value == getattr(empty, item.name) and item.name != "sign_in"):
            continue
        if isinstance(value, Path | Way):
            value = str(value)
        row[item.name] = list(value) if isinstance(value, tuple) else value
    return row
