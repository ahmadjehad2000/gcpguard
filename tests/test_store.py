import os
import sqlite3
import stat
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from gcpguard.model import Completeness
from gcpguard.store import (
    Asset,
    Snapshot,
    SnapshotBusy,
    SnapshotTooNew,
    TokenRepeated,
    Unit,
    UnitState,
)

UNIT = Unit("compute.googleapis.com/Firewall", "RESOURCE", "organizations/1")


def asset(name: str) -> Asset:
    return Asset(
        f"//x/{name}", UNIT.data_type, "projects/7", ("projects/7", "organizations/1"), {"n": name}
    )


@pytest.fixture
def snap(tmp_path: Path):
    with Snapshot.create(tmp_path / "s.sqlite", scope="organizations/1") as snapshot:
        snapshot.add_units([UNIT])
        yield snapshot


def test_pages_and_position_are_saved_together(snap: Snapshot) -> None:
    snap.save_page(UNIT, [asset("a"), asset("b")], next_token="t2")
    assert snap.position(UNIT) == "t2"
    assert snap.state(UNIT) is UnitState.RUNNING
    found, evidence = snap.assets(UNIT.data_type)
    assert [a.data["n"] for a in found] == ["a", "b"]
    assert evidence[0].completeness is Completeness.PARTIAL
    snap.save_page(UNIT, [asset("c")], next_token="")
    assert snap.state(UNIT) is UnitState.COMPLETE
    assert snap.assets(UNIT.data_type)[1][0].completeness is Completeness.COMPLETE


def test_a_failed_write_keeps_neither_the_page_nor_the_position(snap: Snapshot) -> None:
    snap.save_page(UNIT, [asset("a")], next_token="t2")
    bad = Asset("//x/b", UNIT.data_type, "", (), {"n": object()})
    with pytest.raises(TypeError):
        snap.save_page(UNIT, [asset("c"), bad], next_token="t3")
    assert snap.position(UNIT) == "t2"
    assert len(snap.assets(UNIT.data_type)[0]) == 1


def test_a_type_nobody_asked_for_is_missing_not_empty(snap: Snapshot) -> None:
    found, evidence = snap.assets("run.googleapis.com/Service")
    assert found == []
    assert evidence[0].completeness is Completeness.MISSING


def test_repeated_page_token_is_detected(snap: Snapshot) -> None:
    snap.save_page(UNIT, [], next_token="t2")
    snap.save_page(UNIT, [], next_token="t3")
    with pytest.raises(TokenRepeated):
        snap.save_page(UNIT, [], next_token="t2")
    assert snap.position(UNIT) == "t3"


def test_restart_discards_the_old_pages(snap: Snapshot) -> None:
    snap.save_page(UNIT, [asset("a")], next_token="t2")
    snap.restart(UNIT)
    assert snap.position(UNIT) == ""
    assert snap.assets(UNIT.data_type)[0] == []
    snap.save_page(UNIT, [asset("b")], next_token="t2")  # the token may be used again


@pytest.mark.parametrize("state", [UnitState.FAILED, UnitState.BLOCKED, UnitState.PARTIAL])
def test_an_unfinished_unit_explains_itself(snap: Snapshot, state: UnitState) -> None:
    snap.finish(UNIT, state, missing="firewall rules", how_to_clear="grant a role")
    evidence = snap.assets(UNIT.data_type)[1][0]
    assert not evidence.complete
    assert (evidence.missing, evidence.how_to_clear) == ("firewall rules", "grant a role")


def test_secrets_never_reach_the_disk(snap: Snapshot, tmp_path: Path) -> None:
    secret = "hunter2-very-secret"
    snap.save_page(
        UNIT,
        [
            Asset(
                "//x/s", UNIT.data_type, "", (), {"env": [{"name": "DB_PASSWORD", "value": secret}]}
            )
        ],
        next_token="",
    )
    found = snap.assets(UNIT.data_type)[0][0]
    assert found.secrets[0].path == "env[DB_PASSWORD]"
    for file in tmp_path.iterdir():
        if file.suffix != ".lock":
            assert secret.encode() not in file.read_bytes()


def test_a_second_scan_on_the_same_snapshot_is_refused(snap: Snapshot, tmp_path: Path) -> None:
    code = textwrap.dedent("""
        import sys
        from pathlib import Path
        from gcpguard.store import Snapshot, SnapshotBusy
        try:
            Snapshot.open(Path(sys.argv[1]))
        except SnapshotBusy as error:
            print(error)
            sys.exit(7)
    """)
    done = subprocess.run(
        [sys.executable, "-c", code, str(tmp_path / "s.sqlite")],
        capture_output=True,
        encoding="utf-8",
    )
    assert done.returncode == 7, done.stderr
    assert "another gcpguard" in done.stdout


def test_reading_is_allowed_while_a_scan_runs(snap: Snapshot, tmp_path: Path) -> None:
    snap.save_page(UNIT, [asset("a")], next_token="")
    with Snapshot.open(tmp_path / "s.sqlite", read_only=True) as reader:
        assert len(reader.assets(UNIT.data_type)[0]) == 1


def test_a_newer_file_format_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "s.sqlite"
    Snapshot.create(path, scope="projects/p").close()
    raw = sqlite3.connect(path)
    raw.execute("PRAGMA user_version = 999")
    raw.close()
    with pytest.raises(SnapshotTooNew):
        Snapshot.open(path)


@pytest.mark.skipif(os.name == "nt", reason="Windows uses access lists, tested separately")
def test_files_are_private_on_posix(snap: Snapshot, tmp_path: Path) -> None:
    for file in tmp_path.iterdir():
        assert stat.S_IMODE(file.stat().st_mode) == 0o600, file.name


@pytest.mark.skipif(os.name != "nt", reason="Windows only")
def test_files_are_private_on_windows(tmp_path: Path) -> None:
    from gcpguard.private import make_private_dir

    folder = tmp_path / "reports"
    make_private_dir(folder)
    (folder / "f.txt").write_text("x", encoding="utf-8")
    listing = subprocess.run(
        [r"C:\Windows\System32\icacls.exe", str(folder / "f.txt")],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
    ).stdout
    entries = [line for line in listing.splitlines() if ":(" in line]
    assert len(entries) == 1, listing


@pytest.mark.process
def test_a_kill_between_any_two_writes_leaves_a_valid_snapshot(tmp_path: Path) -> None:
    """Kill a real writer at 12 different moments, then compare with the truth."""
    code = textwrap.dedent("""
        import os, sys
        from pathlib import Path
        from gcpguard.store import Asset, Snapshot, Unit
        unit = Unit("t/T", "RESOURCE", "projects/p")
        path, stop = Path(sys.argv[1]), int(sys.argv[2])
        snap = Snapshot.create(path, scope="projects/p")
        snap.add_units([unit])
        step = 0
        def trace(statement):
            global step
            step += 1
            if step == stop:
                os._exit(9)
        snap.connection.set_trace_callback(trace)
        for page in range(1, 6):
            rows = [Asset(f"//x/{page}-{i}", "t/T", "", (), {}) for i in range(10)]
            snap.save_page(unit, rows, next_token=f"t{page + 1}" if page < 5 else "")
    """)
    unit = Unit("t/T", "RESOURCE", "projects/p")
    seen = set()
    stops = range(2, 110, 9)
    children = [
        subprocess.Popen([sys.executable, "-c", code, str(tmp_path / f"{n}.sqlite"), str(n)])
        for n in stops
    ]
    for child, n in zip(children, stops, strict=True):
        child.wait(60)
        with Snapshot.open(tmp_path / f"{n}.sqlite") as snap:
            assert snap.connection.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
            pages = len(snap.assets("t/T")[0]) / 10
            token = snap.position(unit)
            assert pages == int(pages)
            if snap.state(unit) is UnitState.COMPLETE:
                assert pages == 5
            else:
                assert token == (f"t{int(pages) + 1}" if pages else "")
            seen.add(pages)
    assert len(seen) > 2, "the kills did not hit different moments"


def test_busy_error_type() -> None:
    assert issubclass(SnapshotBusy, RuntimeError)


@pytest.mark.process
def test_a_kill_during_creation_never_leaves_a_broken_snapshot(tmp_path: Path) -> None:
    code = textwrap.dedent("""
        import os, sqlite3, sys
        from pathlib import Path
        import gcpguard.store as store
        path, stop = Path(sys.argv[1]), int(sys.argv[2])
        step = 0
        def trace(statement):
            global step
            step += 1
            if step == stop:
                os._exit(9)
        original = sqlite3.connect
        def connect(*args, **kwargs):
            connection = original(*args, **kwargs)
            connection.set_trace_callback(trace)
            return connection
        store.sqlite3.connect = connect
        store.Snapshot.create(path, scope="projects/p")
    """)
    stops = range(1, 20, 2)
    children = [
        subprocess.Popen([sys.executable, "-c", code, str(tmp_path / f"{n}.sqlite"), str(n)])
        for n in stops
    ]
    killed = 0
    for child, n in zip(children, stops, strict=True):
        killed += child.wait(60) == 9
        path = tmp_path / f"{n}.sqlite"
        opener = Snapshot.open(path) if path.exists() else Snapshot.create(path, scope="projects/p")
        with opener as snap:
            assert snap.get_meta("scope") == "projects/p"
            assert snap.units() == []
    assert killed >= 5
