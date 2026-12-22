"""Where scans are kept, and how to find an earlier one."""

import json
import os
import re
import shutil
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

import platformdirs

from gcpguard.private import make_private_dir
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

    def scans(self) -> list[Scan]:
        """All readable scans, newest first."""
        found = []
        for folder in sorted(self.folder.glob("*"), reverse=True) if self.folder.exists() else ():
            path = folder / "scan.sqlite"
            if not _ID.match(folder.name) or not path.exists():
                continue
            try:
                with Snapshot.open(path, read_only=True) as snapshot:
                    data = json.loads(snapshot.get_meta("score") or "{}")
                    found.append(
                        Scan(
                            folder.name, path, snapshot.get_meta("scope"),
                            snapshot.get_meta("created"), data.get("low", -1), data.get("high", -1),
                        )
                    )  # fmt: skip
            except SnapshotTooNew:
                continue
        return found

    def latest(self, scope: str = "") -> Scan | None:
        return next((s for s in self.scans() if scope in ("", s.scope)), None)

    def before(self, name: str, scope: str) -> list[Scan]:
        """Earlier scans of the same scope that were finished, newest first."""
        return [s for s in self.scans() if s.scope == scope and s.id < name and s.judged]

    def purge(self, *, older_than: timedelta | None, now: datetime) -> list[str]:
        """Delete scans, and nothing else that may lie in the folder."""
        gone = []
        for scan in self.scans():
            if older_than is not None and now - datetime.fromisoformat(scan.created) < older_than:
                continue
            shutil.rmtree(scan.path.parent)
            gone.append(scan.id)
        return gone
