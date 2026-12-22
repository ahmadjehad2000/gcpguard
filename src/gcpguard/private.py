"""Files and folders that only the current user can read."""

import contextlib
import os
import sys
from functools import cache
from pathlib import Path
from types import TracebackType
from typing import IO, Self


def make_private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    if sys.platform == "win32":
        _only_me(path, folder=True)
    else:
        path.chmod(0o700)


def make_private_file(path: Path) -> None:
    """Create the file if needed, then restrict it. Never truncates."""
    with contextlib.suppress(FileExistsError):
        os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    if sys.platform == "win32":
        _only_me(path, folder=False)
    else:
        path.chmod(0o600)


if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    _TOKEN_QUERY, _TOKEN_USER = 0x8, 1
    _DACL, _PROTECTED_DACL = 0x4, 0x80000000
    _advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    _kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel.GetCurrentProcess.restype = wintypes.HANDLE
    _kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    _kernel.LocalFree.argtypes = (ctypes.c_void_p,)
    _advapi.OpenProcessToken.argtypes = (
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    )
    _advapi.GetTokenInformation.argtypes = (
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    )
    _advapi.ConvertSidToStringSidW.argtypes = (ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p))
    _advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = (
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.c_void_p,
    )
    _advapi.SetFileSecurityW.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_void_p)

    def _done(ok: int) -> None:
        if not ok:
            raise ctypes.WinError(ctypes.get_last_error())

    @cache
    def _my_sid() -> str:
        """The identifier of the user who runs this process."""
        token, size = wintypes.HANDLE(), wintypes.DWORD()
        _done(
            _advapi.OpenProcessToken(_kernel.GetCurrentProcess(), _TOKEN_QUERY, ctypes.byref(token))
        )
        try:
            _advapi.GetTokenInformation(token, _TOKEN_USER, None, 0, ctypes.byref(size))
            data = ctypes.create_string_buffer(size.value)
            _done(_advapi.GetTokenInformation(token, _TOKEN_USER, data, size, ctypes.byref(size)))
        finally:
            _kernel.CloseHandle(token)
        text = ctypes.c_void_p()
        # The answer starts with a pointer to the identifier.
        sid = ctypes.cast(data, ctypes.POINTER(ctypes.c_void_p))[0]
        _done(_advapi.ConvertSidToStringSidW(sid, ctypes.byref(text)))
        try:
            return ctypes.wstring_at(text.value or 0)
        finally:
            _kernel.LocalFree(text)

    def _only_me(path: Path, *, folder: bool) -> None:
        """Replace all rights by one entry for this user, and stop inheriting any others.

        This asks Windows directly. The command icacls behaves differently between versions.
        """
        inherit = "OICI" if folder else ""
        rights = f"D:P(A;{inherit};FA;;;{_my_sid()})"
        descriptor = ctypes.c_void_p()
        _done(
            _advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                rights, 1, ctypes.byref(descriptor), None
            )
        )
        try:
            wanted = _DACL | _PROTECTED_DACL
            _done(_advapi.SetFileSecurityW(str(path), wanted, descriptor))
        finally:
            _kernel.LocalFree(descriptor)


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
