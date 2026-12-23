"""The real program in a process of its own, with a slow cloud. Started by test_quit.py.

Arguments: the stage at which somebody quits, how they do it, and a folder for everything.
"""

import asyncio
import os
import sys
import time
from pathlib import Path
from typing import Any

stage, way, home = sys.argv[1], sys.argv[2], Path(sys.argv[3])
os.environ["GCPGUARD_HOME"] = str(home)
here = Path(__file__).parent
sys.path[:0] = [str(here.parent), str(here.parent / "scan")]

from demo import ORG, demo_cloud  # noqa: E402
from world import FakeClock  # noqa: E402

import gcpguard.export.bundle as bundle  # noqa: E402
import gcpguard.tui.app as tui  # noqa: E402
from gcpguard import app as controller  # noqa: E402
from gcpguard.app import Options  # noqa: E402
from gcpguard.prowler import runner  # noqa: E402
from gcpguard.scan import engine  # noqa: E402
from gcpguard.scan.auth import SignIn  # noqa: E402

FOREVER = 60.0  # much longer than any test waits


def reached(name: str) -> None:
    (home / "reached").write_text(name, encoding="utf-8")


def slow(function: Any, at: str) -> Any:
    def wrapped(*args: Any, **named: Any) -> Any:
        if stage == at:
            reached(at)
            time.sleep(FOREVER)
        return function(*args, **named)

    return wrapped


engine.RealClock = FakeClock  # type: ignore[misc, assignment]
cloud = demo_cloud(hostile=False)
cloud.call = slow(cloud.call, "reading")  # type: ignore[method-assign]
controller.connect = slow(lambda _: (cloud, SignIn(None, "id-501", "ann@x.test")), "connecting")
controller.judge = slow(controller.judge, "judging")
bundle.make_pdf = slow(bundle.make_pdf, "writing")
if stage == "prowler":
    child = home / "prowler.py"
    child.write_text(
        "import subprocess, sys, time\n"
        "kid = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        f"open({str(home / 'kid')!r}, 'w').write(str(kid.pid))\n"
        f"open({str(home / 'reached')!r}, 'w').write('prowler')\n"
        "time.sleep(60)\n",
        encoding="utf-8",
    )
    runner.COMMAND = (sys.executable, str(child))
options = Options(scope=ORG, prowler=stage == "prowler", out=home / "reports")

if way.startswith("cli"):
    from gcpguard.cli import main

    out = str(home / "reports")
    sys.argv = ["gcpguard", "scan", "--scope", ORG, "--out", out]
    sys.argv += [] if stage == "prowler" else ["--no-prowler"]
    main()
    raise SystemExit("main never returns")

app = tui.GcpguardApp(options)


async def person(pilot: Any) -> None:
    await pilot.pause(0.3)
    while len(app.screen_stack) > 1:
        app.pop_screen()
    app.start_scan(options)
    while not (home / "reached").exists():
        await asyncio.sleep(0.02)
    await asyncio.sleep(0.3)
    if way == "signal":
        while not app._exit:
            await asyncio.sleep(0.05)
        return
    (home / "pressed").write_text(str(time.time()), encoding="utf-8")
    await pilot.press(way)
    await pilot.pause(0.2)
    if not app._exit:
        await pilot.press(way)


app.run_and_leave(headless=True, auto_pilot=person, size=(100, 30))
