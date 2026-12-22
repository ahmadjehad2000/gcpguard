import random
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from demo import ORG, demo_cloud
from world import FakeClock, direct_call

from gcpguard import app as controller
from gcpguard.app import Options
from gcpguard.checks.engine import load_checks, types_to_read
from gcpguard.library import Library
from gcpguard.report import Settings, save_score
from gcpguard.scan.auth import SignIn
from gcpguard.scan.session import scan
from gcpguard.tui.app import GcpguardApp

NOW = datetime(2027, 1, 10, 9, 0, tzinfo=UTC)
ENGINE: dict[str, Any] = {"clock": FakeClock(), "call": direct_call, "rng": random.Random(1)}


@pytest.fixture(scope="session")
def stored(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Two scans of the demo organization, made once and copied for each test."""
    import asyncio

    folder = tmp_path_factory.mktemp("scans")
    library = Library(folder / "scans")
    for day, fixed in ((8, True), (9, False)):
        name, snap = library.create(ORG, NOW.replace(day=day))
        with snap:
            asyncio.run(
                scan(snap, demo_cloud(fixed=fixed), types_to_read(load_checks().values()), **ENGINE)
            )
            snap.set_meta("created", NOW.replace(day=day).isoformat())
        report = controller.judge(library, name, Settings())
        from gcpguard.store import Snapshot

        with Snapshot.open(library.path(name)) as snap:
            save_score(snap, report)
    return folder


@pytest.fixture
def make_app(
    stored: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Callable[..., GcpguardApp]:
    import shutil

    shutil.copytree(stored / "scans", tmp_path / "home" / "scans")
    monkeypatch.setenv("GCPGUARD_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(controller, "clock", lambda: NOW)
    monkeypatch.setattr("gcpguard.tui.app.clock", lambda: NOW)
    cloud = demo_cloud()
    monkeypatch.setattr(controller, "connect", lambda _: (cloud, SignIn(None, "", "x")))

    def make(**options: Any) -> GcpguardApp:
        return GcpguardApp(
            Options(out=tmp_path / "reports", prowler=False), engine_options=dict(ENGINE), **options
        )

    return make
