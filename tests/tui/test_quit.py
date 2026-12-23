"""Quitting works at any moment, at once, and leaves nothing behind."""

import os
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from demo import ORG
from test_tui import ready, screen_text, until
from textual.widgets import Input

from gcpguard import app as controller
from gcpguard import leaving, procs
from gcpguard.app import Options
from gcpguard.library import Library
from gcpguard.store import Snapshot
from gcpguard.tui.app import GcpguardApp
from gcpguard.tui.windows import (
    AcceptRisk,
    Connections,
    Help,
    Leave,
    LiveScan,
    Menu,
    ReportSaved,
    Stopped,
)

Make = Callable[..., GcpguardApp]
CHILD = Path(__file__).with_name("quit_child.py")


# --- real processes


def alive(pid: int) -> bool:
    if sys.platform == "win32":
        done = subprocess.run(
            ["tasklist", "/FI", f"PID eq {pid}"], capture_output=True, text=True, check=False  # noqa: S607
        )  # fmt: skip
        return str(pid) in done.stdout
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    state = Path(f"/proc/{pid}/stat")
    return not state.exists() or state.read_text("utf-8").rsplit(")", 1)[1].split()[0] != "Z"


def start(stage: str, way: str, home: Path) -> subprocess.Popen[bytes]:
    home.mkdir()
    extra: dict[str, Any] = {}
    if sys.platform == "win32":
        extra["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    return subprocess.Popen(
        [sys.executable, str(CHILD), stage, way, str(home)],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        env=os.environ | {"TMP": str(home), "TEMP": str(home), "TMPDIR": str(home)}, **extra,
    )  # fmt: skip


def ended(child: subprocess.Popen[bytes], home: Path) -> str:
    """Everything that has to be true after quitting, whatever was going on."""
    try:
        out = child.communicate(timeout=20)[0].decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        child.kill()
        raise AssertionError(f"it did not end: {child.communicate()[0]!r}") from None
    assert "Traceback" not in out, out
    left = [p.name for p in home.glob("gcpguard-*")] + [p.name for p in home.glob("*/.unfinished*")]
    assert not left, "nothing may be left behind"
    if (kid := home / "kid").exists():
        pid, end = int(kid.read_text()), time.monotonic() + 5
        while alive(pid) and time.monotonic() < end:
            time.sleep(0.1)
        assert not alive(pid), "Prowler goes on without us"
    for scan in Library(home / "scans").scans():
        with Snapshot.open(scan.path) as snapshot:  # not locked, and not damaged
            assert snapshot.get_meta("scope") == ORG
    return out


STAGES = ("connecting", "reading", "prowler", "judging", "writing")


@pytest.mark.parametrize("stage", STAGES)
@pytest.mark.parametrize("key", ["q", "ctrl+c"])
def test_quitting_ends_the_process_at_once(stage: str, key: str, tmp_path: Path) -> None:
    home = tmp_path / "home"
    child = start(stage, key, home)
    out = ended(child, home)
    took = time.time() - float((home / "pressed").read_text())
    assert child.returncode == 0
    assert took < 8, f"it took {took:.1f} seconds"  # a call to Google takes 60 here
    if stage in ("reading", "prowler"):
        assert "gcpguard scan --resume 2" in out, "the way to go on is on the terminal"
    if stage in ("judging", "writing"):
        assert "The scan is saved" in out


def _reached(child: subprocess.Popen[bytes], home: Path) -> None:
    end = time.monotonic() + 40
    while not (home / "reached").exists():
        assert child.poll() is None, child.communicate()[0]
        assert time.monotonic() < end
        time.sleep(0.05)
    time.sleep(0.4)


@pytest.mark.parametrize("stage", ["reading", "prowler", "judging"])
def test_the_command_line_stops_at_once_too(stage: str, tmp_path: Path) -> None:
    home = tmp_path / "home"
    child = start(stage, "cli", home)
    _reached(child, home)
    began = time.monotonic()
    kind = signal.CTRL_BREAK_EVENT if sys.platform == "win32" else signal.SIGINT
    child.send_signal(kind)
    if stage == "judging":  # everything is read, so the first one lets it finish
        time.sleep(0.5)
        child.send_signal(kind)
    ended(child, home)
    assert time.monotonic() - began < 8


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no such signals")
@pytest.mark.parametrize("name", ["SIGTERM", "SIGHUP"])
@pytest.mark.parametrize("way", ["signal", "cli"])
def test_a_closed_terminal_leaves_no_prowler_behind(name: str, way: str, tmp_path: Path) -> None:
    home = tmp_path / "home"
    child = start("prowler", way, home)
    _reached(child, home)
    child.send_signal(getattr(signal, name))
    ended(child, home)


# --- inside the interface


@pytest.fixture
def held(monkeypatch: pytest.MonkeyPatch) -> Iterator[dict[str, threading.Event]]:
    """Steps of a scan that wait until the test lets them go."""
    gates = {name: threading.Event() for name in ("connect", "judge", "export")}
    for gate in gates.values():
        gate.set()
    for name, gate in gates.items():
        real = getattr(controller, name)

        def waiting(*args: Any, real: Any = real, gate: threading.Event = gate) -> Any:
            gate.wait(20)
            return real(*args)

        monkeypatch.setattr(controller, name, waiting)
        if name == "export":
            monkeypatch.setattr("gcpguard.tui.app.export", waiting)
    yield gates
    for gate in gates.values():
        gate.set()


WINDOWS: dict[str, Callable[[GcpguardApp], Any]] = {
    "help": lambda app: Help(),
    "menu": lambda app: Menu([("1", "x", "page(1)")]),
    "stopped": lambda app: Stopped("The scan was stopped.", can_sign_in=True),
    "saved": lambda app: ReportSaved(controller.Saved(Path("x"), (), ())),
    "connections": lambda app: Connections([], None),
}


@pytest.mark.parametrize("key", ["q", "ctrl+q", "ctrl+c"])
@pytest.mark.parametrize("window", WINDOWS)
async def test_no_window_locks_anybody_in(make_app: Make, window: str, key: str) -> None:
    app = make_app()
    async with app.run_test(size=(100, 36)) as pilot:
        await ready(pilot)
        await app.push_screen(WINDOWS[window](app))
        await pilot.pause()
        await pilot.press(key)
        await until(pilot, lambda: app._exit)
    assert app.return_value == 0


async def test_q_in_a_text_field_is_a_letter(make_app: Make) -> None:
    app = make_app()
    async with app.run_test(size=(100, 36)) as pilot:
        report = (await ready(pilot)).report
        assert report is not None
        await app.push_screen(AcceptRisk([report.plan[0].closes[0]], controller.clock().date()))
        await until(pilot, lambda: isinstance(app.focused, Input))
        await pilot.press("q")
        assert not app._exit and app.screen.query_one("#reason", Input).value == "q"
        app.screen.query_one("#cancel").focus()
        await pilot.press("q")
        await pilot.pause()
        assert not app._exit, "beside the field it must not throw away what was typed"
        await pilot.press("ctrl+q")
        await until(pilot, lambda: app._exit)


async def test_a_running_scan_asks_once_and_can_go_on(
    make_app: Make, held: dict[str, threading.Event]
) -> None:
    held["connect"].clear()
    app = make_app()
    async with app.run_test(size=(100, 36)) as pilot:
        await ready(pilot)
        app.start_scan(Options(scope=ORG, prowler=False, export=False))
        await until(pilot, lambda: isinstance(app.screen, LiveScan))
        await pilot.press("q")
        await until(pilot, lambda: "A scan is running" in screen_text(app))
        assert "saved" in screen_text(app)
        await pilot.press("escape")
        await until(pilot, lambda: isinstance(app.screen, LiveScan))
        assert app._run is not None and not app._run.control.stopped.is_set()
        held["connect"].set()
        await until(pilot, lambda: app._run is None)
        assert app.report is not None and not app._exit


async def test_the_interface_answers_while_the_result_is_made(
    make_app: Make, held: dict[str, threading.Event]
) -> None:
    held["judge"].clear()
    app = make_app()
    async with app.run_test(size=(100, 36)) as pilot:
        await until(pilot, lambda: app.is_running)
        app.start_scan(Options(scope=ORG, prowler=False, export=False))
        await until(pilot, lambda: app._live is not None and app._live.at_the_end)
        assert app._live is not None
        assert "Judging" in screen_text(app)
        await pilot.press("escape")  # there is nothing left to stop
        assert app._run is not None and not app._run.control.stopped.is_set()
        await pilot.press("q")
        await until(pilot, lambda: isinstance(app.screen, Leave))
        assert "Only its report would be missing" in screen_text(app)
        held["judge"].set()  # it becomes ready while the question is open
        await until(pilot, lambda: app._run is None)
        assert not isinstance(app.screen, Leave), "the question has no meaning any more"
        assert app.report is not None


async def test_a_report_that_is_being_written_is_not_lost_without_a_question(
    make_app: Make, held: dict[str, threading.Event]
) -> None:
    app = make_app()
    async with app.run_test(size=(100, 36)) as pilot:
        await ready(pilot)
        held["export"].clear()
        await pilot.press("e", "e", "q")
        await until(pilot, lambda: "still being written" in screen_text(app))
        await pilot.press("escape")
        held["export"].set()
        await until(pilot, lambda: isinstance(app.screen, ReportSaved))
        await pilot.press("escape", "q")
        await until(pilot, lambda: app._exit)


# --- leaving nothing behind


def test_temporary_folders_go_away_in_every_case(tmp_path: Path) -> None:
    with leaving.temporary() as folder:
        (folder / "x").write_text("raw")
    assert not folder.exists()
    kept = tmp_path / "half"
    kept.mkdir()
    leaving.remember(kept)
    leaving.clean()
    assert not kept.exists()
    leaving.forget(kept)


def test_only_our_own_old_folders_are_swept(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("tempfile.gettempdir", lambda: str(tmp_path))
    names = ["gcpguard-abcd1234", "gcpguard-example-abcd1234", "gcpguard-notes", "other-abcd1234"]
    for name in [*names, "gcpguard-new45678"]:
        (tmp_path / name).mkdir()
    for name in names:
        os.utime(tmp_path / name, (0, 0))
    leaving.sweep()
    assert {p.name for p in tmp_path.iterdir()} == {
        "gcpguard-notes", "other-abcd1234", "gcpguard-new45678",
    }  # fmt: skip


def test_every_child_ends_when_we_end() -> None:
    done: list[procs.Finished] = []
    code = "import time; time.sleep(60)"
    thread = threading.Thread(
        target=lambda: done.append(procs.run([sys.executable, "-c", code], timeout=50))
    )
    thread.start()
    end = time.monotonic() + 10
    while not procs._families and time.monotonic() < end:
        time.sleep(0.01)
    time.sleep(0.3)
    procs.stop_all()
    thread.join(10)
    assert done and done[0].returncode != 0


def test_an_error_in_the_background_comes_to_the_front() -> None:
    from gcpguard.cli import _in_background

    def fails() -> None:
        raise TimeoutError("Google did not answer")

    assert _in_background(lambda: 7) == 7
    with pytest.raises(TimeoutError, match="Google"):
        _in_background(fails)
