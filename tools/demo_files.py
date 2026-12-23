"""Make the screenshots and the sample report from an invented organization. No network.

Run: uv run python tools/demo_files.py docs/images docs/sample-report
"""

import asyncio
import os
import random
import shutil
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tests" / "scan")]

from demo import ORG, demo_cloud
from world import FakeClock, direct_call

from gcpguard import app as controller
from gcpguard import gcloud
from gcpguard.checks.engine import load_checks, types_to_read
from gcpguard.export.bundle import write_bundle
from gcpguard.library import Library
from gcpguard.report import Report, Settings, save_score
from gcpguard.scan.auth import SignIn
from gcpguard.scan.session import scan
from gcpguard.store import Snapshot
from gcpguard.tui.app import GcpguardApp
from gcpguard.tui.setup import Setup
from gcpguard.tui.welcome import example_library

NOW = datetime(2027, 1, 10, 9, 5, tzinfo=UTC)
SETTINGS = Settings(label="Example Company")


def make_scans(library: Library) -> Report:
    kinds = types_to_read(load_checks().values())
    for day in range(1, 10):
        cloud = demo_cloud(hostile=day > 6, fixed=day in (5, 6, 7, 8))
        name, snapshot = library.create(ORG, NOW.replace(day=day))
        with snapshot:
            asyncio.run(
                scan(
                    snapshot,
                    cloud,
                    kinds,
                    clock=FakeClock(),
                    call=direct_call,
                    rng=random.Random(day),
                )
            )
            snapshot.set_meta("created", NOW.replace(day=day).isoformat())
            snapshot.set_meta("no_prowler", "this is an invented organization")
        report = controller.judge(library, name, SETTINGS)
        with Snapshot.open(library.path(name)) as snapshot:
            save_score(snapshot, report)
    return report


def make_example(folder: Path) -> None:
    """The two scans that somebody can look at before signing in. They are part of the package."""
    folder.mkdir(parents=True, exist_ok=True)
    kinds = types_to_read(load_checks().values())
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as place:
        library = Library(Path(place) / "scans")
        for day, fixed in ((14, True), (21, False)):
            moment = datetime(2026, 12, day, 9, 0, tzinfo=UTC)
            name, snapshot = library.create(ORG, moment)
            with snapshot:
                cloud = demo_cloud(hostile=False, fixed=fixed, busy=True)
                asyncio.run(
                    scan(snapshot, cloud, kinds, clock=FakeClock(), call=direct_call,
                         rng=random.Random(day))
                )  # fmt: skip
                snapshot.set_meta("created", moment.isoformat())
                snapshot.set_meta("no_prowler", "this is an invented organization")
                snapshot.set_meta("signed_in", "nobody. This is an example")
            report = controller.judge(library, name, Settings())
            with Snapshot.open(library.path(name)) as snapshot:
                save_score(snapshot, report)
                snapshot.connection.execute("PRAGMA journal_mode = DELETE")
                snapshot.connection.execute("VACUUM")
            shutil.copyfile(library.path(name), folder / f"{name}.scan")


async def pictures(folder: Path) -> None:
    clean = Library(example_library().folder)  # the same example that comes with gcpguard
    shots = (
        ("overview", (120, 34), ["1"]),
        ("action-plan", (120, 30), ["2"]),
        ("takeover-path", (100, 24), ["3", "down", "enter"]),
        ("results", (132, 38), ["4", "down", "down"]),
        ("results-light", (132, 38), ["t", "4"]),
        ("small", (80, 24), ["4"]),
        ("small-overview", (80, 24), ["1"]),
    )
    for name, size, keys in shots:
        app = GcpguardApp(library=clean)
        async with app.run_test(size=size) as pilot:
            while app.report is None:
                await pilot.pause(0.05)
            await pilot.press(*keys)
            await pilot.pause(0.3)
            (folder / f"{name}.svg").write_text(app.export_screenshot(), encoding="utf-8")
    app = GcpguardApp(library=clean)
    async with app.run_test(size=(116, 22)) as pilot:
        while app.report is None:
            await pilot.pause(0.05)
        await pilot.press("2")
        app.page.rows.select(next(j for j in app.report.jobs if j.key == "run.public_ingress"))
        await pilot.press("enter")
        await pilot.pause(0.3)
        await pilot.press("space", "down", "space", "down", "space", "down")
        await pilot.pause(0.3)
        (folder / "job.svg").write_text(app.export_screenshot(), encoding="utf-8")


async def setup_picture(folder: Path) -> None:
    """The step that shows what an account can read, with an invented account."""
    cloud = demo_cloud()
    cloud.refused = {
        "cloudasset.assets.listResource", "cloudkms.cryptoKeys.list", "redis.instances.list",
    }  # fmt: skip
    controller.connect = lambda _: (cloud, SignIn(None, "id-501", "ann@example.test"))
    gcloud.accounts = lambda: [gcloud.Account("ann@example.test", True)]
    app = GcpguardApp()
    async with app.run_test(size=(110, 22)) as pilot:
        app.push_screen(setup := Setup())
        while not setup.query("#ways"):
            await pilot.pause(0.05)
        while not any(getattr(row, "account", "") for row in setup.query_one("#ways").items):
            await pilot.pause(0.05)
        for step in (1, 2):
            if step == 2:
                setup.query_one("#scope").value = "projects/id-501"
            await pilot.press("ctrl+n")
            while setup._step != step or setup._busy:
                await pilot.pause(0.05)
        await pilot.pause(0.3)
        (folder / "setup-access.svg").write_text(app.export_screenshot(), encoding="utf-8")


def main() -> None:
    images, sample = Path(sys.argv[1]), Path(sys.argv[2])
    images.mkdir(parents=True, exist_ok=True)
    controller.clock = lambda: NOW
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as home:
        os.environ["GCPGUARD_HOME"] = home
        make_example(ROOT / "src" / "gcpguard" / "example")
        report = make_scans(Library())
        asyncio.run(pictures(images))
        asyncio.run(setup_picture(images))
        saved = write_bundle(report, Path(home) / "out", now=NOW)
        if saved.problems:
            raise SystemExit("; ".join(saved.problems))
        sample.mkdir(parents=True, exist_ok=True)
        for file in saved.folder.iterdir():
            shutil.copyfile(file, sample / file.name)
    print(f"{len(list(images.glob('*.svg')))} pictures, {len(list(sample.iterdir()))} report files")


if __name__ == "__main__":
    main()
