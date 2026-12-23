"""Run a child process and guarantee that its whole family stops.

Windows uses a Job Object, macOS and Linux use a process group. Output goes to
temporary files, not pipes, so a surviving grandchild can never block a read.
"""

import contextlib
import os
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from gcpguard import leaving

_POLL_SECONDS = 0.05  # the longest pause between two looks at the child
_GRACE_SECONDS = 3.0


def find_program(name: str) -> str:
    """The full path of a program in PATH, or an empty text.

    Python's own search looks into the current folder first on Windows. A program that lies
    there by accident, or on purpose, must not be started.
    """
    endings = [""]
    if sys.platform == "win32":
        endings = [e.lower() for e in os.environ.get("PATHEXT", ".EXE;.CMD;.BAT").split(";") if e]
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        place = Path(folder.strip('"'))
        if not folder or not place.is_absolute():
            continue
        for ending in endings:
            path = place / f"{name}{ending}"
            if path.is_file() and os.access(path, os.X_OK):
                return str(path)
    return ""


@dataclass(frozen=True)
class Finished:
    returncode: int | None
    stdout: str
    stderr: str
    timed_out: bool = False
    cancelled: bool = False


if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    _KILL_ON_JOB_CLOSE = 0x2000
    _EXTENDED_LIMIT_INFORMATION = 9
    _CREATE_SUSPENDED = 0x4

    class _BasicLimits(ctypes.Structure):
        _fields_ = (
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        )

    class _ExtendedLimits(ctypes.Structure):
        _fields_ = (
            ("BasicLimitInformation", _BasicLimits),
            ("IoInfo", ctypes.c_uint64 * 6),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        )

    _kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel.CreateJobObjectW.restype = wintypes.HANDLE
    _kernel.CreateJobObjectW.argtypes = (ctypes.c_void_p, wintypes.LPCWSTR)
    _kernel.SetInformationJobObject.argtypes = (
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
    )
    _kernel.AssignProcessToJobObject.argtypes = (wintypes.HANDLE, wintypes.HANDLE)
    _kernel.TerminateJobObject.argtypes = (wintypes.HANDLE, wintypes.UINT)
    _kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    _ntdll = ctypes.WinDLL("ntdll")
    _ntdll.NtResumeProcess.argtypes = (wintypes.HANDLE,)

    class _Family:
        """A job that dies with us: closing its last handle kills every member."""

        def __init__(self) -> None:
            self._job = _kernel.CreateJobObjectW(None, None)
            limits = _ExtendedLimits()
            limits.BasicLimitInformation.LimitFlags = _KILL_ON_JOB_CLOSE
            if not self._job or not _kernel.SetInformationJobObject(
                self._job, _EXTENDED_LIMIT_INFORMATION, ctypes.byref(limits), ctypes.sizeof(limits)
            ):
                raise ctypes.WinError(ctypes.get_last_error())

        def start(
            self, args: Sequence[str], out: int, err: int, env: Mapping[str, str] | None, cwd: Path
        ) -> subprocess.Popen[bytes]:
            # Start suspended so the child cannot start anything outside the job.
            child = subprocess.Popen(  # noqa: S603 - argument list, never a shell
                list(args),
                stdin=subprocess.DEVNULL,
                stdout=out,
                stderr=err,
                env=env,
                cwd=cwd,
                creationflags=_CREATE_SUSPENDED | subprocess.CREATE_NO_WINDOW,
            )
            handle = int(child._handle)  # type: ignore[attr-defined]
            if not _kernel.AssignProcessToJobObject(self._job, handle):
                error = ctypes.WinError(ctypes.get_last_error())
                child.kill()
                raise error
            _ntdll.NtResumeProcess(handle)
            return child

        def stop(self, child: subprocess.Popen[bytes]) -> None:
            _kernel.TerminateJobObject(self._job, 1)
            child.wait()

        def kill(self) -> None:
            _kernel.TerminateJobObject(self._job, 1)

        def close(self) -> None:
            _kernel.CloseHandle(self._job)

else:

    class _Family:
        """A process group of its own, stopped politely first and then firmly."""

        def __init__(self) -> None:
            self._group = 0

        def start(
            self, args: Sequence[str], out: int, err: int, env: Mapping[str, str] | None, cwd: Path
        ) -> subprocess.Popen[bytes]:
            child = subprocess.Popen(  # noqa: S603 - argument list, never a shell
                list(args),
                stdin=subprocess.DEVNULL,
                stdout=out,
                stderr=err,
                env=env,
                cwd=cwd,
                start_new_session=True,
            )
            self._group = child.pid
            return child

        def kill(self) -> None:
            if self._group:
                self._signal(self._group, signal.SIGKILL)

        def stop(self, child: subprocess.Popen[bytes]) -> None:
            self._signal(child.pid, signal.SIGTERM)
            with contextlib.suppress(subprocess.TimeoutExpired):
                child.wait(_GRACE_SECONDS)
            self._signal(child.pid, signal.SIGKILL)
            child.wait()

        @staticmethod
        def _signal(group: int, number: signal.Signals) -> None:
            # The group may already be gone (macOS reports EPERM for zombies).
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(group, number)

        def close(self) -> None:
            pass


_families: set[_Family] = set()
_families_lock = threading.RLock()


def stop_all() -> None:
    """The program ends now, so every child has to end too."""
    with _families_lock:
        for family in _families:
            family.kill()


def run(
    args: Sequence[str],
    *,
    timeout: float,
    env: Mapping[str, str] | None = None,
    cwd: Path | None = None,
    cancel: threading.Event | None = None,
) -> Finished:
    """Run args to completion, a timeout or a cancel. No family member outlives this call."""
    with leaving.temporary() as folder:
        out_path, err_path = folder / "out", folder / "err"
        timed_out = cancelled = False
        family = _Family()
        with _families_lock:
            if leaving.ending.is_set():
                family.close()
                return Finished(None, "", "", cancelled=True)
            _families.add(family)
        try:
            with out_path.open("wb") as out, err_path.open("wb") as err:
                child = family.start(args, out.fileno(), err.fileno(), env, cwd or Path.cwd())
            deadline = time.monotonic() + timeout
            pause = 0.002
            try:
                while child.poll() is None:
                    if leaving.ending.is_set() or (cancel is not None and cancel.is_set()):
                        cancelled = True
                        break
                    if time.monotonic() >= deadline:
                        timed_out = True
                        break
                    time.sleep(pause)
                    pause = min(_POLL_SECONDS, pause * 1.5)
            finally:
                code = child.returncode
                family.stop(child)
        finally:
            with _families_lock:
                _families.discard(family)
            family.close()
        return Finished(
            returncode=code,
            stdout=out_path.read_text(encoding="utf-8", errors="replace"),
            stderr=err_path.read_text(encoding="utf-8", errors="replace"),
            timed_out=timed_out,
            # Killed because the program ends, and not because something was wrong with it.
            cancelled=cancelled or leaving.ending.is_set(),
        )
