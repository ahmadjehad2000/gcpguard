"""One scan, one SQLite file. A page and its next position are saved together or not at all."""

import json
import sqlite3
from collections.abc import Callable, Iterable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from types import TracebackType
from typing import Any, ClassVar, Self

from gcpguard.model import Completeness, Evidence
from gcpguard.private import FileLock, make_private_dir, make_private_file
from gcpguard.redact import Hit, redact

SCHEMA_VERSION = 1
UNCHECKED = "access not checked yet"  # until a sample of the listed access was read again

_SCHEMA = """
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE units (
  id TEXT PRIMARY KEY, data_type TEXT NOT NULL, content TEXT NOT NULL, scope TEXT NOT NULL,
  state TEXT NOT NULL, read_time TEXT NOT NULL DEFAULT '', next_token TEXT NOT NULL DEFAULT '',
  pages INTEGER NOT NULL DEFAULT 0, route TEXT NOT NULL DEFAULT '',
  missing TEXT NOT NULL DEFAULT '', how_to_clear TEXT NOT NULL DEFAULT ''
) WITHOUT ROWID;
CREATE INDEX units_type ON units (data_type, content);
CREATE TABLE tokens (
  unit_id TEXT NOT NULL, token TEXT NOT NULL, PRIMARY KEY (unit_id, token)
) WITHOUT ROWID;
CREATE TABLE assets (
  unit_id TEXT NOT NULL, name TEXT NOT NULL, asset_type TEXT NOT NULL, project TEXT NOT NULL,
  ancestors TEXT NOT NULL, data TEXT NOT NULL, secrets TEXT NOT NULL,
  PRIMARY KEY (unit_id, name, asset_type)
) WITHOUT ROWID;
CREATE TABLE events (
  seq INTEGER PRIMARY KEY, at TEXT NOT NULL, unit_id TEXT NOT NULL, kind TEXT NOT NULL,
  text TEXT NOT NULL
);
"""


class SnapshotBusy(RuntimeError):
    pass


class SnapshotTooNew(RuntimeError):
    pass


class TokenRepeated(RuntimeError):
    """The server sent a page position we already used: following it would never end."""


class UnitState(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETE = "complete"
    PARTIAL = "partial"
    FAILED = "failed"
    BLOCKED = "blocked"
    OFF = "off"  # the service is switched off, or the data belongs to another level
    SPLIT = "split"  # replaced by units with smaller scopes


FINAL = frozenset(
    {
        UnitState.COMPLETE,
        UnitState.PARTIAL,
        UnitState.FAILED,
        UnitState.BLOCKED,
        UnitState.OFF,
    }
)


@dataclass(frozen=True, slots=True, order=True)
class Unit:
    """The smallest piece of work that can succeed, fail and resume alone."""

    data_type: str
    content: str
    scope: str

    @property
    def id(self) -> str:
        return f"{self.data_type}|{self.content}|{self.scope}"


@dataclass(frozen=True, slots=True)
class Asset:
    name: str
    asset_type: str
    project: str
    ancestors: tuple[str, ...]
    data: dict[str, Any]
    secrets: tuple[Hit, ...] = field(default=())


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


class Snapshot:
    SYNCHRONOUS: ClassVar = "FULL"  # survive a power loss, not only a kill

    def __init__(self, connection: sqlite3.Connection, path: Path, lock: FileLock | None) -> None:
        self.connection = connection
        self.path = path
        self._lock = lock
        self.listeners: list[Callable[[str, str, str], None]] = []

    @classmethod
    def create(cls, path: Path, *, scope: str) -> Self:
        if path.exists():
            raise FileExistsError(path)
        if not path.parent.exists():
            # SQLite adds side files of its own, and they inherit the rights of the folder.
            make_private_dir(path.parent)
        lock = cls._take_lock(path)
        # Build it under another name first: a kill must not leave a half-made snapshot.
        draft = path.with_name(path.name + ".new")
        for leftover in (draft, *(draft.with_name(draft.name + end) for end in ("-wal", "-shm"))):
            leftover.unlink(missing_ok=True)
        make_private_file(draft)
        snapshot = cls(cls._connect(draft), draft, None)
        with snapshot._write():
            for statement in _SCHEMA.split(";"):
                if statement.strip():
                    snapshot.connection.execute(statement)
            snapshot.connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            snapshot.connection.executemany(
                "INSERT INTO meta VALUES (?, ?)", [("scope", scope), ("created", now())]
            )
        snapshot.close()
        draft.replace(path)
        return cls(cls._connect(path), path, lock)

    @classmethod
    def open(cls, path: Path, *, read_only: bool = False, shared_lock: bool = False) -> Self:
        """Open a scan. With shared_lock the caller already holds the lock in this process."""
        if not path.exists():
            raise FileNotFoundError(path)
        lock = None if read_only or shared_lock else cls._take_lock(path)
        connection = None
        try:
            connection = cls._connect(path, read_only=read_only)
            found = connection.execute("PRAGMA user_version").fetchone()[0]
            if found > SCHEMA_VERSION:
                raise SnapshotTooNew(f"{path} was written by a newer gcpguard (format {found})")
        except BaseException:
            # An open handle would keep Windows from deleting the damaged file.
            if connection:
                connection.close()
            if lock:
                lock.release()
            raise
        return cls(connection, path, lock)

    @staticmethod
    def _take_lock(path: Path) -> FileLock:
        lock_path = path.with_name(path.name + ".lock")
        if not lock_path.exists():
            make_private_file(lock_path)
        lock = FileLock(lock_path)
        if not lock.acquire():
            raise SnapshotBusy(f"another gcpguard is already writing to {path}")
        return lock

    @classmethod
    def _connect(cls, path: Path, *, read_only: bool = False) -> sqlite3.Connection:
        # SQLite gives its side files the same permissions as the main file.
        connection = sqlite3.connect(path, isolation_level=None, timeout=10)
        try:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.execute(f"PRAGMA synchronous = {cls.SYNCHRONOUS}")
            if read_only:
                connection.execute("PRAGMA query_only = ON")
        except BaseException:
            connection.close()
            raise
        return connection

    def close(self) -> None:
        self.connection.close()
        if self._lock:
            self._lock.release()

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        kind: type[BaseException] | None,
        error: BaseException | None,
        trace: TracebackType | None,
    ) -> None:
        self.close()

    @contextmanager
    def _write(self) -> Iterator[None]:
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self.connection.execute("ROLLBACK")
            raise
        self.connection.execute("COMMIT")

    # --- facts about the scan

    def get_meta(self, key: str, default: str = "") -> str:
        row = self.connection.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return str(row[0]) if row else default

    def set_meta(self, key: str, value: str) -> None:
        with self._write():
            self.connection.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", (key, value))

    def log(self, unit_id: str, kind: str, text: str) -> None:
        with self._write():
            self._log(unit_id, kind, text)
        self.tell(unit_id, kind, text)

    def tell(self, unit_id: str, kind: str, text: str) -> None:
        """Let a progress display know. It must not be able to disturb the scan."""
        for listener in self.listeners:
            listener(unit_id, kind, text)

    def _log(self, unit_id: str, kind: str, text: str) -> None:
        self.connection.execute(
            "INSERT INTO events (at, unit_id, kind, text) VALUES (?, ?, ?, ?)",
            (now(), unit_id, kind, text),
        )

    def events(self) -> list[tuple[str, str, str, str]]:
        return self.connection.execute(
            "SELECT at, unit_id, kind, text FROM events ORDER BY seq"
        ).fetchall()

    # --- units

    def add_units(self, units: Iterable[Unit]) -> None:
        """Known units keep their progress, so this is safe to repeat on resume."""
        with self._write():
            self.connection.executemany(
                "INSERT OR IGNORE INTO units (id, data_type, content, scope, state) "
                "VALUES (?, ?, ?, ?, ?)",
                [(u.id, u.data_type, u.content, u.scope, UnitState.PENDING) for u in units],
            )

    def units(self, *states: UnitState) -> list[Unit]:
        rows = self.connection.execute(
            "SELECT data_type, content, scope, state FROM units ORDER BY id"
        )
        return [Unit(t, c, s) for t, c, s, state in rows if not states or state in states]

    def progress(self) -> tuple[int, int]:
        """How many units there are now, and how many of them are over."""
        rows = self.connection.execute(
            "SELECT state, COUNT(*) FROM units WHERE state != ? GROUP BY state", (UnitState.SPLIT,)
        ).fetchall()
        return sum(n for _, n in rows), sum(n for state, n in rows if state in FINAL)

    def _unit(self, unit: Unit, column: str) -> str:
        row = self.connection.execute(
            f"SELECT {column} FROM units WHERE id = ?",  # noqa: S608 - fixed column names
            (unit.id,),
        ).fetchone()
        if row is None:
            raise KeyError(unit.id)
        return str(row[0])

    def state(self, unit: Unit) -> UnitState:
        return UnitState(self._unit(unit, "state"))

    def position(self, unit: Unit) -> str:
        return self._unit(unit, "next_token")

    def read_time(self, unit: Unit) -> str:
        return self._unit(unit, "read_time")

    def route(self, unit: Unit) -> str:
        return self._unit(unit, "route")

    def begin(self, unit: Unit, *, route: str, read_time: str = "") -> None:
        """Start a unit on a route. Pages from another route are discarded, never mixed."""
        with self._write():
            if self.route(unit) not in ("", route):
                self._clear(unit)
            self.connection.execute(
                "UPDATE units SET state = ?, route = ?, "
                "read_time = CASE read_time WHEN '' THEN ? ELSE read_time END WHERE id = ?",
                (UnitState.RUNNING, route, read_time, unit.id),
            )

    def save_page(
        self,
        unit: Unit,
        assets: Sequence[Asset],
        *,
        next_token: str,
        gap: str = "",
        weakness: str = "",
        how_to_clear: str = "",
        never_empty: bool = False,
    ) -> None:
        """Save a page. The last page also decides the state, in the same transaction.

        A weakness of the route makes the unit partial. A listing that can never be empty
        fails when it is.
        """
        gap = "; ".join(text for text in (gap, "" if next_token else weakness) if text)
        rows = []
        for asset in assets:
            safe = redact(asset.data)
            rows.append(
                (
                    unit.id,
                    asset.name,
                    asset.asset_type,
                    asset.project,
                    json.dumps(asset.ancestors),
                    json.dumps(safe.data, ensure_ascii=False, separators=(",", ":")),
                    json.dumps([[hit.path, hit.kind] for hit in (*asset.secrets, *safe.hits)]),
                )
            )
        with self._write():
            if next_token:
                try:
                    self.connection.execute(
                        "INSERT INTO tokens VALUES (?, ?)", (unit.id, next_token)
                    )
                except sqlite3.IntegrityError:
                    raise TokenRepeated(unit.id) from None
            self.connection.executemany(
                "INSERT OR REPLACE INTO assets VALUES (?,?,?,?,?,?,?)", rows
            )
            self.connection.execute(
                "UPDATE units SET next_token = ?1, pages = pages + 1, "
                "missing = CASE ?2 WHEN '' THEN missing ELSE ?2 END, "
                "state = CASE WHEN ?1 != '' THEN 'running' "
                "WHEN ?2 != '' OR missing != '' THEN 'partial' ELSE 'complete' END WHERE id = ?3",
                (next_token, gap, unit.id),
            )
            if gap and how_to_clear:
                self.connection.execute(
                    "UPDATE units SET how_to_clear = ? WHERE id = ?", (how_to_clear, unit.id)
                )
            if never_empty and not next_token and not self.has_assets(unit):
                self.connection.execute(
                    "UPDATE units SET state = ?, missing = ?, how_to_clear = ? WHERE id = ?",
                    (
                        UnitState.FAILED,
                        f"{unit.data_type} in {unit.scope}: empty listing, which cannot be right",
                        "run gcpguard doctor; the scanner may not be allowed to see it",
                        unit.id,
                    ),
                )
        self.tell(unit.id, "page" if next_token else "done", str(len(rows)))

    def restart(self, unit: Unit) -> None:
        with self._write():
            self._clear(unit)

    def _clear(self, unit: Unit) -> None:
        self.connection.execute("DELETE FROM assets WHERE unit_id = ?", (unit.id,))
        self.connection.execute("DELETE FROM tokens WHERE unit_id = ?", (unit.id,))
        self.connection.execute(
            "UPDATE units SET next_token = '', pages = 0, read_time = '', state = ?, "
            "missing = '', how_to_clear = '' WHERE id = ?",
            (UnitState.PENDING, unit.id),
        )

    def finish(
        self, unit: Unit, state: UnitState, *, missing: str = "", how_to_clear: str = ""
    ) -> None:
        if state is not UnitState.COMPLETE and not (missing and how_to_clear):
            raise ValueError("an unfinished unit must say what is missing and how to clear it")
        with self._write():
            self.connection.execute(
                "UPDATE units SET state = ?, missing = ?, how_to_clear = ? WHERE id = ?",
                (state, missing, how_to_clear, unit.id),
            )

    def split(self, unit: Unit, parts: Iterable[Unit], *, hidden: str = "") -> None:
        """Replace a unit by smaller ones, and keep a gap for what they cannot cover."""
        with self._write():
            self._clear(unit)
            self.connection.execute(
                "UPDATE units SET state = ? WHERE id = ?", (UnitState.SPLIT, unit.id)
            )
            insert = (
                "INSERT OR IGNORE INTO units "
                "(id, data_type, content, scope, state, missing, how_to_clear) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)"
            )
            for part in parts:
                self.connection.execute(
                    insert,
                    (part.id, part.data_type, part.content, part.scope, UnitState.PENDING, "", ""),
                )
            if hidden:
                gap = Unit(unit.data_type, unit.content, f"{unit.scope}#hidden")
                how = "give the scanner access to the whole scope"
                self.connection.execute(
                    insert,
                    (gap.id, gap.data_type, gap.content, gap.scope, UnitState.FAILED, hidden, how),
                )
            self._log(unit.id, "split", hidden or "reading smaller scopes instead")

    # --- reading back

    def unit_assets(self, unit: Unit) -> list[Asset]:
        rows = self.connection.execute(
            "SELECT name, asset_type, project, ancestors, data FROM assets "
            "WHERE unit_id = ? ORDER BY name",
            (unit.id,),
        )
        return [Asset(n, t, p, tuple(json.loads(a)), json.loads(d)) for n, t, p, a, d in rows]

    def has_assets(self, unit: Unit) -> bool:
        row = self.connection.execute(
            "SELECT 1 FROM assets WHERE unit_id = ? LIMIT 1", (unit.id,)
        ).fetchone()
        return row is not None

    def unit_evidence(self, unit: Unit) -> Evidence:
        row = self.connection.execute(
            "SELECT id, scope, state, missing, how_to_clear FROM units WHERE id = ?", (unit.id,)
        ).fetchone()
        return self._evidence(*row)

    def evidence_of(self, *contents: str) -> tuple[Evidence, ...]:
        """How completely every unit with this kind of content was read."""
        return tuple(
            self.unit_evidence(unit)
            for unit in self.units()
            if unit.content in contents and self.state(unit) is not UnitState.SPLIT
        )

    def evidence(self, data_type: str, content: str = "RESOURCE") -> tuple[Evidence, ...]:
        rows = self.connection.execute(
            "SELECT id, scope, state, missing, how_to_clear FROM units "
            "WHERE data_type = ? AND content = ? AND state != ? ORDER BY id",
            (data_type, content, UnitState.SPLIT),
        ).fetchall()
        if not rows:
            return (
                Evidence(
                    f"{data_type}|{content}",
                    Completeness.MISSING,
                    f"{data_type} was not read in this scan",
                    "start a new scan with this version of gcpguard",
                ),
            )
        return tuple(self._evidence(*row) for row in rows)

    def _evidence(self, unit_id: str, scope: str, state: str, missing: str, how: str) -> Evidence:
        if state == UnitState.COMPLETE and "|IAM_POLICY|" in unit_id and self.get_meta(UNCHECKED):
            return Evidence(
                unit_id, Completeness.PARTIAL,
                f"* in {scope}: the second look at a sample did not come to its end",
                "run gcpguard scan --resume",
            )  # fmt: skip
        if state == UnitState.COMPLETE:
            return Evidence(unit_id, Completeness.COMPLETE)
        level = (
            Completeness.PARTIAL
            if state in (UnitState.PARTIAL, UnitState.RUNNING)
            else Completeness.MISSING
        )
        data_type = unit_id.split("|", 1)[0]
        return Evidence(
            unit_id,
            level,
            missing or f"{data_type} in {scope} was not fully read",
            how or "run gcpguard scan --resume",
            off=state == UnitState.OFF,
        )

    def assets(
        self, data_type: str, content: str = "RESOURCE"
    ) -> tuple[list[Asset], tuple[Evidence, ...]]:
        """Assets, always together with proof of how completely they were read."""
        rows = self.connection.execute(
            "SELECT a.name, a.asset_type, a.project, a.ancestors, a.data, a.secrets "
            "FROM assets a JOIN units u ON u.id = a.unit_id "
            "WHERE u.data_type = ? AND u.content = ? ORDER BY a.name",
            (data_type, content),
        )
        found = [
            Asset(
                name,
                asset_type,
                project,
                tuple(json.loads(ancestors)),
                json.loads(data),
                tuple(Hit(path, kind) for path, kind in json.loads(secrets)),
            )
            for name, asset_type, project, ancestors, data, secrets in rows
        ]
        return found, self.evidence(data_type, content)
