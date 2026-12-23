"""Write all report files into a temporary folder, then give it its final name."""

import contextlib
import hashlib
import re
import secrets
import shutil
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from gcpguard import leaving
from gcpguard.export.data import to_csv, to_fixes, to_json
from gcpguard.export.html import to_html
from gcpguard.export.junit import to_junit
from gcpguard.export.pdf import make_pdf
from gcpguard.export.sarif import to_sarif
from gcpguard.private import make_private_dir
from gcpguard.report import Report

RENAME_TRIES, RENAME_WAIT = 20, 0.25
_OLD = 24 * 3600.0
_RESERVED = {"CON", "PRN", "AUX", "NUL", *(f"{d}{n}" for d in ("COM", "LPT") for n in range(1, 10))}


@dataclass(frozen=True, slots=True)
class Saved:
    folder: Path
    files: tuple[str, ...]
    problems: tuple[str, ...]  # what could not be written, in words


def default_folder() -> Path:
    """The home folder, because Documents is often copied to a cloud by itself."""
    return Path.home() / "gcpguard-reports"


def folder_name(scope: str, now: datetime) -> str:
    plain = re.sub(r"[^A-Za-z0-9._-]+", "-", scope).strip("-.")[:60].strip("-.") or "scope"
    if plain.split(".", 1)[0].upper() in _RESERVED:
        plain = f"scope-{plain}"[:60]
    return f"{now:%Y-%m-%d-%H%M}_{plain}"


def _write(path: Path, data: bytes) -> None:
    leaving.go_on()
    path.write_bytes(data)


def _forget_halves(root: Path) -> None:
    """After a crash. A folder with SHA256SUMS is complete and belongs to the person."""
    for folder in root.glob(".unfinished-????????"):
        with contextlib.suppress(OSError):
            old = time.time() - folder.stat().st_mtime > _OLD
            if old and not folder.is_symlink() and not (folder / "SHA256SUMS").exists():
                shutil.rmtree(folder, ignore_errors=True)


def write_bundle(report: Report, root: Path, *, now: datetime, pdf: bool = True) -> Saved:
    if not root.exists():
        # A folder that is already there belongs to somebody else. Its rights stay as they are.
        make_private_dir(root)
    _forget_halves(root)
    draft = root / f".unfinished-{secrets.token_hex(4)}"
    make_private_dir(draft)
    leaving.remember(draft)  # half a report helps nobody
    # The data comes first: it matters most, and the PDF is the most likely to fail.
    makers: list[tuple[str, Callable[[], bytes]]] = [
        ("results.json", lambda: to_json(report).encode("utf-8")),
        ("results.csv", lambda: to_csv(report).encode("utf-8")),
        ("results.sarif", lambda: to_sarif(report).encode("utf-8")),
        ("results.junit.xml", lambda: to_junit(report).encode("utf-8")),
        ("fixes.txt", lambda: to_fixes(report).encode("utf-8")),
        ("report.html", lambda: to_html(report).encode("utf-8")),
    ]
    if pdf:
        makers.append(("report.pdf", lambda: make_pdf(report, now)))
    sums, problems = [], []
    for name, make in makers:
        try:
            data = make()
            _write(draft / name, data)
        except Exception as error:
            # One broken file must not take the others with it.
            (draft / name).unlink(missing_ok=True)
            problems.append(f"{name} could not be written: {error}")
        else:
            sums.append((name, hashlib.sha256(data).hexdigest()))
    try:
        text = "".join(f"{digest}  {name}\n" for name, digest in sums)
        _write(draft / "SHA256SUMS", text.encode("utf-8"))
    except OSError as error:
        problems.append(f"SHA256SUMS could not be written: {error}")
    if not sums:
        leaving.forget(draft)
        raise OSError(f"no report file could be written to {root}: {'; '.join(problems)}")
    folder, problem = _rename(draft, root / folder_name(report.scope_name, now))
    if problem:
        problems.append(problem)
    return Saved(folder, tuple(name for name, _ in sums), tuple(problems))


def _rename(draft: Path, wanted: Path) -> tuple[Path, str]:
    """Virus scanners on Windows hold new files for a moment, so try for a while."""
    reason = ""
    for _ in range(RENAME_TRIES):
        target, number = wanted, 2
        while target.exists():
            target, number = wanted.with_name(f"{wanted.name}-{number}"), number + 1
        try:
            leaving.keep(draft, target)
        except OSError as error:
            reason = str(error)
            time.sleep(RENAME_WAIT)
        else:
            return target, ""
    leaving.forget(draft)  # it is complete, only its name is not nice
    return draft, f"the folder could not be renamed and is still called {draft.name}: {reason}"
