"""Child processes must stop completely, including anything they started themselves."""

import sys
import textwrap
import threading
import time
from pathlib import Path

import pytest

from gcpguard.procs import run

pytestmark = pytest.mark.process

BEAT = """
import sys, time
while True:
    with open(sys.argv[1], "a", encoding="utf-8") as f:
        f.write("x")
    time.sleep(0.05)
"""


def family(tmp_path: Path, then: str) -> tuple[list[str], Path]:
    """A child that starts a grandchild which keeps writing to a file."""
    beat, heart = tmp_path / "beat.py", tmp_path / "heart.txt"
    beat.write_text(BEAT, encoding="utf-8")
    parent = tmp_path / "parent.py"
    parent.write_text(
        textwrap.dedent(f"""
        import pathlib, subprocess, sys, time
        subprocess.Popen([sys.executable, {str(beat)!r}, {str(heart)!r}])
        heart = pathlib.Path({str(heart)!r})
        while not (heart.exists() and heart.stat().st_size):
            time.sleep(0.02)
        print("started", flush=True)
        {then}
        """),
        encoding="utf-8",
    )
    return [sys.executable, str(parent)], heart


def assert_silent(heart: Path) -> None:
    before = heart.stat().st_size
    assert before > 0
    time.sleep(0.6)
    assert heart.stat().st_size == before, "the grandchild is still running"


def test_timeout_kills_the_whole_family(tmp_path: Path) -> None:
    args, heart = family(tmp_path, "time.sleep(60)")
    started = time.monotonic()
    done = run(args, timeout=3)
    assert done.timed_out and not done.cancelled
    assert "started" in done.stdout
    assert time.monotonic() - started < 15
    assert_silent(heart)


def test_a_clean_exit_leaves_no_orphans(tmp_path: Path) -> None:
    args, heart = family(tmp_path, "sys.exit(3)")
    done = run(args, timeout=30)
    assert (done.returncode, done.timed_out) == (3, False)
    assert_silent(heart)


def test_cancel_stops_early(tmp_path: Path) -> None:
    args, heart = family(tmp_path, "time.sleep(60)")
    cancel = threading.Event()

    def when_alive() -> None:
        while not heart.exists():
            time.sleep(0.02)
        cancel.set()

    threading.Thread(target=when_alive, daemon=True).start()
    done = run(args, timeout=50, cancel=cancel)
    assert done.cancelled and not done.timed_out
    assert_silent(heart)


def test_large_output_and_other_languages_survive() -> None:
    code = "import sys; sys.stdout.reconfigure(encoding='utf-8'); print('مشروع' * 100000)"
    done = run([sys.executable, "-c", code], timeout=30)
    assert done.returncode == 0
    assert done.stdout.strip() == "مشروع" * 100000


def test_arguments_are_never_read_by_a_shell() -> None:
    hostile = '$(whoami) & echo hacked | "quoted" %PATH%'
    done = run([sys.executable, "-c", "import sys; print(sys.argv[1])", hostile], timeout=30)
    assert done.stdout.strip() == hostile
