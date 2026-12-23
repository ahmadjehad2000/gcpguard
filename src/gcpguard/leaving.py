"""End the program at once, and leave nothing behind.

Python waits at its end for every thread, and a thread can wait a minute for Google. Nobody who
quits should wait for that. Everything that was read is already saved, so it is safe to go.
"""

import contextlib
import logging
import os
import re
import shutil
import sys
import tempfile
import threading
import time
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import NoReturn

GRACE = 1.0  # seconds in which a scan can close its file and stop its helpers by itself
_PATIENCE = 3.0  # Windows can hold files for a moment after their process ended
_OLD = 24 * 3600.0
_OLD_EXAMPLE = 7 * _OLD  # only invented data, and an interface can stay open for days
_OURS = re.compile(r"^gcpguard-(?:example-)?[a-z0-9_]{8}$")
_folders: set[Path] = set()
_lock = threading.RLock()  # a signal can come while this thread already has it
ending = threading.Event()  # from here on nothing new may begin


def remember(folder: Path) -> None:
    """This folder is only needed while the program runs."""
    with _lock:
        _folders.add(folder)


def forget(folder: Path) -> None:
    with _lock:
        _folders.discard(folder)


def keep(draft: Path, target: Path) -> None:
    """Give a finished folder its name. Never while the program ends and cleans up."""
    with _lock:
        if ending.is_set():
            raise Ending
        draft.rename(target)
        _folders.discard(draft)


def go_on() -> None:
    if ending.is_set():
        raise Ending


class Ending(BaseException):
    """The program ends now. Like KeyboardInterrupt, this is no error that somebody handles."""


@contextlib.contextmanager
def temporary() -> Iterator[Path]:
    """A private folder that also disappears when the program ends in the middle."""
    folder = Path(tempfile.mkdtemp(prefix="gcpguard-"))
    remember(folder)
    try:
        yield folder
    finally:
        if not _is_left(folder):  # otherwise it is tried again at the end
            forget(folder)


def clean() -> None:
    from gcpguard import procs

    procs.stop_all()
    with _lock:
        left = list(_folders)
    end = time.monotonic() + _PATIENCE
    while left := [folder for folder in left if _is_left(folder)]:
        if time.monotonic() > end:
            return
        time.sleep(0.05)


def _is_left(folder: Path) -> bool:
    shutil.rmtree(folder, ignore_errors=True)
    return folder.exists()


def sweep() -> None:
    """After a crash or a power cut: remove our temporary folders that are older than a day."""
    with contextlib.suppress(OSError):
        for folder in Path(tempfile.gettempdir()).glob("gcpguard-*"):
            with contextlib.suppress(OSError):
                limit = _OLD_EXAMPLE if "-example-" in folder.name else _OLD
                old = time.time() - folder.stat().st_mtime > limit
                if old and _OURS.match(folder.name) and folder.is_dir() and not folder.is_symlink():
                    shutil.rmtree(folder, ignore_errors=True)


def now(code: int, wait_for: Sequence[threading.Event] = ()) -> NoReturn:
    """Give the scan a moment to end properly, clean up, and go."""
    with contextlib.suppress(KeyboardInterrupt):  # an impatient person gets it even faster
        end = time.monotonic() + GRACE
        for over in wait_for:
            over.wait(max(0.0, end - time.monotonic()))
    ending.set()
    with contextlib.suppress(KeyboardInterrupt):
        clean()
    logging.shutdown()
    for stream in (sys.stdout, sys.stderr):
        with contextlib.suppress(Exception):
            stream.flush()
    os._exit(code)


__all__ = [
    "GRACE", "Ending", "clean", "ending", "forget", "go_on", "keep", "now", "remember", "sweep",
    "temporary",
]  # fmt: skip
