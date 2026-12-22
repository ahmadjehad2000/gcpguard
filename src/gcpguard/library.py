"""Where scans are kept, and how to find an earlier one."""

import json
import os
import re
import shutil
import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

import platformdirs

from gcpguard.private import FileLock, make_private_dir
from gcpguard.store import Snapshot, SnapshotTooNew

_ID = re.compile(r"^\d{8}-\d{6}(?:-\d+)?$")


def home() -> Path:
    """GCPGUARD_HOME moves everything, which is useful for tests and shared machines."""
    if moved := os.environ.get("GCPGUARD_HOME"):
        return Path(moved)
    return Path(platformdirs.user_data_path("gcpguard", appauthor=False))


def config_file(name: str) -> Path:
    if os.environ.get("GCPGUARD_HOME"):
        return home() / name
    return Path(platformdirs.user_config_path("gcpguard", appauthor=False)) / name


@dataclass(frozen=True, slots=True)
class Scan:
    id: str
    path: Path
    scope: str
    created: str
    low: int = -1
    high: int = -1

    @property
    def judged(self) -> bool:
        return self.low >= 0


class Library:
    def __init__(self, folder: Path | None = None) -> None:
        self.folder = folder or home() / "scans"

    def create(self, scope: str, now: datetime) -> tuple[str, Snapshot]:
        make_private_dir(self.folder)
        name = base = f"{now:%Y%m%d-%H%M%S}"
        number = 1
        while (self.folder / name).exists():
            number += 1
            name = f"{base}-{number}"
        return name, Snapshot.create(self.folder / name / "scan.sqlite", scope=scope)

    def path(self, name: str) -> Path:
        if not _ID.match(name):
            raise FileNotFoundError(f"{name} is not the name of a scan")
        path = self.folder / name / "scan.sqlite"
        if not path.exists():
            raise FileNotFoundError(f"there is no scan called {name}")
        return path

    def _folders(self) -> list[Path]:
        if not self.folder.exists():
            return []
        found = (f for f in self.folder.glob("*") if _ID.match(f.name))
        return sorted((f for f in found if (f / "scan.sqlite").exists()), reverse=True)

    @staticmethod
    def _read(folder: Path) -> Scan | None:
        path = folder / "scan.sqlite"
        try:
            with Snapshot.open(path, read_only=True) as snapshot:
                data = json.loads(snapshot.get_meta("score") or "{}")
                return Scan(
                    folder.name, path, snapshot.get_meta("scope"), snapshot.get_meta("created"),
                    data.get("low", -1), data.get("high", -1),
                )  # fmt: skip
        except (SnapshotTooNew, sqlite3.Error, ValueError, OSError):
            return None

    def scans(self) -> list[Scan]:
        """All readable scans, newest first."""
        return [scan for folder in self._folders() if (scan := self._read(folder))]

    def damaged(self) -> list[str]:
        """Scans that cannot be read, because they are broken or from a newer gcpguard."""
        return [folder.name for folder in self._folders() if self._read(folder) is None]

    def latest(self, scope: str = "") -> Scan | None:
        return next((s for s in self.scans() if scope in ("", s.scope)), None)

    def before(self, name: str, scope: str) -> list[Scan]:
        """Earlier scans of the same scope that were finished, newest first."""
        return [s for s in self.scans() if s.scope == scope and s.id < name and s.judged]

    def purge(self, *, older_than: timedelta | None, now: datetime) -> list[str]:
        """Delete scans, also broken ones, and nothing else that may lie in the folder."""
        gone = []
        for folder in self._folders():
            # The name holds the time, so that a broken scan has an age too.
            made = datetime.strptime(folder.name[:15], "%Y%m%d-%H%M%S").replace(tzinfo=UTC)
            if older_than is not None and now - made < older_than:
                continue
            lock = FileLock(folder / "scan.sqlite.lock")
            if not lock.acquire():
                continue  # a scan is still running
            lock.release()
            shutil.rmtree(folder)
            gone.append(folder.name)
        return gone
