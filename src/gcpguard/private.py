"""Files and folders that only the current user can read."""

import contextlib
import csv
import os
import sys
from functools import cache
from pathlib import Path
from types import TracebackType
from typing import IO, Self

from gcpguard.procs import run


def make_private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    if sys.platform == "win32":
        _only_me(path, "(OI)(CI)F")
    else:
        path.chmod(0o700)


def make_private_file(path: Path) -> None:
    """Create the file if needed, then restrict it. Never truncates."""
    with contextlib.suppress(FileExistsError):
        os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    if sys.platform == "win32":
        _only_me(path, "F")
    else:
        path.chmod(0o600)


def _system32(name: str) -> str:
    return str(Path(os.environ.get("SYSTEMROOT", r"C:\Windows"), "System32", name))


@cache
def _my_sid() -> str:
    done = run([_system32("whoami.exe"), "/user", "/fo", "csv", "/nh"], timeout=20)
    sid = next(csv.reader([done.stdout.strip()]))[-1]
    if not sid.startswith("S-1-"):
        raise OSError("Windows did not report the current user's identifier")
    return sid


def _only_me(path: Path, rights: str) -> None:
    done = run(
        [
            _system32("icacls.exe"),
            str(path),
            "/inheritance:r",
            "/grant:r",
            f"*{_my_sid()}:{rights}",
        ],
        timeout=30,
    )
    if done.returncode != 0:
        raise PermissionError(f"could not make {path} private")


class FileLock:
    """An operating system lock. It disappears by itself when the process dies."""

    def __init__(self, path: Path) -> None:
        self._path = path
        self._file: IO[bytes] | None = None

    def acquire(self) -> bool:
        file = self._path.open("a+b")
        try:
            if sys.platform == "win32":
                import msvcrt

                file.seek(0)
                msvcrt.locking(file.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            file.close()
            return False
        self._file = file
        return True

    def release(self) -> None:
        if self._file is not None:
            self._file.close()
            self._file = None

    def __enter__(self) -> Self:
        if not self.acquire():
            raise BlockingIOError(str(self._path))
        return self

    def __exit__(
        self,
        kind: type[BaseException] | None,
        error: BaseException | None,
        trace: TracebackType | None,
    ) -> None:
        self.release()
